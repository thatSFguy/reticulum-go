package rns

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"
)

// Transport is the in-memory glue between interfaces (TCPClient et al),
// local destinations (things we want inbound DATA packets routed to), and
// announce handlers (things that want notification when an announce is
// validated).
//
// The minimal-viable scope here matches what a leaf forwarder needs:
//   - Receive announces, verify them, remember the announcer's identity so
//     we can encrypt Token replies to them later.
//   - Receive DATA packets addressed to one of our local destinations and
//     hand them to the registered callback.
//   - Broadcast our outbound packets on every connected interface.
//
// Out of scope (deferred): transit relaying (HEADER_1<->HEADER_2 conversion,
// path-table-driven next-hop selection, hop-count incrementing). A leaf
// forwarder simply broadcasts; relays in the network do the routing.
type Transport struct {
	mu sync.RWMutex

	interfaces       []Interface
	known            map[string]*KnownIdentity // key: hex dest_hash
	locals           map[string]*LocalDestination
	announceHandlers []AnnounceHandler

	pathRequestsSent     map[string]time.Time // key: hex dest_hash, dedup window for outbound
	pathResponseTagsSeen map[string]time.Time // key: hex tag, dedup for inbound path? we've already responded to

	// SPEC §11 REQUEST/RESPONSE state. requestHandlers is the server
	// side, keyed by hex(§11.3 path hash); pendingRequests is the
	// initiator side, keyed by hex(request_id) so an inbound RESPONSE
	// can be matched to the outbound REQUEST that earned it. Guarded by
	// their own mutex rather than t.mu: a handler runs application code
	// and must not hold the lock every announce and packet contends on.
	requestMu       sync.Mutex
	requestHandlers map[string]*requestHandlerEntry
	pendingRequests map[string]*RequestReceipt

	// segments reassembles §10.11 multi-segment resources, whose parts
	// arrive as independent Resource transfers.
	segments *segmentAssembler

	// maxResourceSegments is the per-Transport ceiling on a §10.11
	// multi-segment transfer's `l`, applied both to what we accept and
	// to what we emit. Set via SetMaxResourceSegments; 0 means the
	// DefaultMaxResourceSegments default, and 1 refuses multi-segment
	// entirely. Never exceeds the MaxAcceptedResourceSegments hard
	// ceiling that ParseResourceAdv enforces underneath it.
	maxResourceSegments int

	// announceStampsLax turns OFF §4.7 enforcement (it is on by default,
	// as in RNS 1.6.2); destinationCost, when non-zero, overrides the
	// required announce stamp value. See SetAnnounceStampEnforcement.
	announceStampsLax bool
	destinationCost   float64

	// lrStampsLax turns OFF §6.1.1 link-request stamp enforcement (on
	// by default, as RNS 1.6.2's LR_STAMPS_ENFORCED).
	lrStampsLax bool

	// prStampsLax turns OFF §7.2.1 path-request stamp enforcement (on
	// by default, as RNS 1.6.2's STAMPS_ENFORCED).
	prStampsLax bool

	// channels holds the §6.8 Channel per link, keyed by hex(link_id).
	channelMu sync.Mutex
	channels  map[string]*Channel

	// pinned holds destinations protected from cache eviction, keyed by
	// hex dest_hash. See PinDestinations.
	pinned map[string]struct{}

	// heard records when each destination last announced, for the
	// announce LOG only, keyed by raw dest_hash and holding unix seconds.
	// Guarded by mu. It outlives eviction from `known` on purpose; see
	// AnnounceLogMemory for why the log cannot rely on `known` alone.
	heard map[[IdentityHashLen]byte]int64

	// retransmitSlots caps concurrent retransmit goroutines spawned by
	// broadcastWithRetransmits (one per inbound LINKREQUEST / path
	// request / link DATA).
	retransmitSlots slotLimiter

	// rlog wraps logger for inbound-driven error paths; see
	// logratelimit.go. Malformed-packet floods must not turn into
	// synchronous disk writes on the dispatcher goroutine.
	rlog *rateLimitedLogger

	// packetProofWaiters tracks outbound DATA packets awaiting their
	// SPEC §6.5 delivery proof (the PacketReceipt concept from upstream
	// RNS). Key: hex of packet_hash[:16] — the synthetic dest_hash the
	// receiver addresses the PROOF to. Registered by
	// RegisterPacketProofWaiter, resolved in handlePacketProof.
	packetProofWaiters map[string]*packetProofWaiter

	// initiatorIdentity, when set, signs SPEC §6.6 LINKIDENTIFY packets
	// emitted on every link the local node initiates that reaches the
	// Active state. Set via SetInitiatorIdentity; nil means we never
	// emit LINKIDENTIFY (the pre-v1.7 behavior). Single-identity service
	// shape (fwdsvc has one identity per process), so a transport-wide
	// setter is sufficient; a multi-identity host would need a
	// per-link-request override.
	initiatorIdentity *Identity

	linkManager *LinkManager

	// lifetime is the configurable timing for RunLinkSweeper. Lazily
	// initialised to defaults on first read so tests that never start
	// the sweeper don't have to set anything.
	lifetime *linkLifetime

	logger Logger
}

// PathRequestDedupWindow caps how often we re-issue a path? request for the
// same target. SPEC §7.2.2 has a much larger 32k-tag table at the relay
// side; we just want to avoid spamming when an unknown sender retransmits.
const PathRequestDedupWindow = 60 * time.Second

// AnnounceLogReturnThreshold is the silence window after which we log a
// repeat announce from a previously-known identity. Periodic re-announces
// arrive every AnnounceInterval (default 10 min) per peer per relay hop;
// on a busy public mesh this fills the log faster than anything else and
// drowns out the lines an operator actually wants to see (new peers,
// link state, errors). Above the threshold we still log once so absence-
// then-return is visible.
const AnnounceLogReturnThreshold = 6 * time.Hour

// AnnounceLogMemory bounds how many destinations the announce log
// remembers having heard, independently of the identity cache.
//
// WHY a second record: the log used to decide "new" from the identity
// cache alone, and that cache is capped at KnownIdentityCapacity. A busy
// public hub carries more announcing peers than that (measured: 7,606
// against 4,096 slots), so peers were evicted between their periodic
// announces and every return was logged as `announce verified (new)`.
// The result was a steady info-level flood of peers we had already seen
// — one operator's journal reached 1.1 GB in three days — and a label
// that was simply wrong. Remembering only a dest_hash and a timestamp
// costs ~30 bytes an entry rather than a whole identity, so this can
// cover several times the cache for well under a megabyte.
//
// It is bounded because fresh identities are free to mint. When full, a
// random entry is dropped: the worst an attacker achieves by flooding it
// is that some peers get logged as new once more, and that line is
// rate-limited anyway (see handleAnnounce). Nothing but the log reads
// this, so its accuracy never affects routing or verification.
const AnnounceLogMemory = 4 * KnownIdentityCapacity

// PathResponseTagDedupWindow bounds how long we remember an inbound
// path? request's 16-byte random tag so we don't emit a path-response
// twice if the same request reaches us through multiple relay hops or
// re-broadcasts. Plays the role of SPEC §7.2.2 discovery_pr_tags, sized for a leaf (§7.2.6 step 4).
const PathResponseTagDedupWindow = 30 * time.Second

// MaxPathResponseTags bounds the path-response dedup map. The expiry
// sweep only removes entries older than the window, so without a hard
// cap a sustained flood of requests aimed at us keeps the map (and
// therefore every sweep) at attacker-chosen size. Far above the handful
// of tags a real relay mesh produces in a 30-second window.
const MaxPathResponseTags = 4096

// KnownIdentityCapacity caps the number of cached known identities to
// prevent a memory-DoS where an attacker on a public mesh broadcasts
// announces from many fresh identities. When at capacity, the entry with
// the oldest LastSeen is evicted. The cap is generous — enough for a
// large active mesh, small enough that even ~150 bytes/entry stays under
// 1 MB of heap.
const KnownIdentityCapacity = 4096

// Interface is anything that can ship Reticulum packets in both directions.
// TCPClient satisfies it; future LoRa or AutoInterface implementations
// would too.
type Interface interface {
	Send(packet []byte) error
	Inbox() <-chan []byte
	Done() <-chan struct{}
}

// Logger is a minimal logging seam so this package doesn't pin a log impl.
type Logger interface {
	Printf(format string, args ...any)
}

type noopLogger struct{}

func (noopLogger) Printf(string, ...any) {}

// KnownIdentity is what we remember after a verified announce. It lets the
// LXMF send path Token-encrypt to the recipient (we need their X25519 pub)
// and prove the source on inbound (we need their Ed25519 pub).
//
// The JSON tags exist so callers can persist the cache to disk and
// restore it on startup via Transport.Restore — without that, a service
// restart loses every learned peer until they re-announce (up to the
// configured AnnounceInterval, default 10 minutes).
type KnownIdentity struct {
	DestHash   []byte    `json:"dest_hash"`
	PublicKey  []byte    `json:"public_key"` // 64 bytes (X25519 || Ed25519)
	NameHash   []byte    `json:"name_hash"`
	AppData    []byte    `json:"app_data"`
	LastSeen   time.Time `json:"last_seen"`
	LastRandom []byte    `json:"last_random"` // last seen random_hash, for cheap replay-defence dedup
	Hops       byte      `json:"hops"`

	// EmittedAt is the announce's own SIGNED emission time (decoded
	// from random_hash). Routing state (Hops/TransportID) is only
	// updated when an announce is at least as recent as this, so a
	// replayed older announce cannot re-route us. See handleAnnounce.
	EmittedAt time.Time `json:"emitted_at,omitempty"`

	// TransportID is the next-hop transport node's identity hash for
	// multi-hop sends, captured from the announce's outer packet header
	// when it arrived as HEADER_2. Nil if the destination announced
	// directly (HEADER_1). Used by Delivery.Send to decide whether to
	// emit HEADER_2 with TransportType=NetworkTransport (SPEC §2.3).
	TransportID []byte `json:"transport_id,omitempty"`

	// RatchetPub is the peer's currently-announced X25519 ratchet
	// public key (§4.2, context_flag = 1), or nil when they publish
	// none. Senders encrypt to this in preference to the long-term key
	// so a later long-term compromise cannot decrypt what we sent
	// under a rotated-out ratchet (§7.3).
	//
	// It is carried inside signed_data, so a peer cannot have a ratchet
	// substituted in transit — but it is still THEIR claim, and losing
	// it only costs forward secrecy, never delivery: §3 permits falling
	// back to the long-term key.
	RatchetPub []byte `json:"ratchet_pub,omitempty"`

	// LinkCost is the cost the destination requires on inbound link
	// requests, from its last announce's validated §4.7 trailer, or nil
	// when it announced none we could validate. A link initiator stamps
	// its LINKREQUEST at this cost, or at LRCost when nil (SPEC §6.1.1).
	LinkCost *float64 `json:"link_cost,omitempty"`

	// StampValue is the measured value of the last announce's §4.7
	// stamp, 0 when it carried none.
	StampValue float64 `json:"stamp_value,omitempty"`

	// PathLearnedAt is when Hops/TransportID were last set from an
	// announce, and PathUsedAt when we last sent along that path. They
	// drive the RNS 1.6 path-expiry rules (SPEC §12.4.2); see UsePath.
	PathLearnedAt time.Time `json:"path_learned_at,omitempty"`
	PathUsedAt    time.Time `json:"path_used_at,omitempty"`
}

const (
	// PathTimeout is Transport.PATH_TIMEOUT: how long a path lasts
	// once learned, used or not (SPEC §12.4.1).
	PathTimeout = 7 * 24 * time.Hour
	// UnusedPathLingerLeaf is Transport.UNUSED_PATH_LINGER_LEAF: a leaf
	// drops a multi-hop path that has never been used once it is this
	// old (SPEC §12.4.2, RNS 1.6).
	UnusedPathLingerLeaf = 12 * time.Minute
)

// pathExpired reports whether a multi-hop path has expired under the
// RNS 1.6 rules a leaf applies (SPEC §12.4.2): older than PathTimeout,
// or never used and older than UnusedPathLingerLeaf. A direct neighbour
// (hops 0) has no path to lose, and an entry without PathLearnedAt (a
// cache restored from before this field existed) is not judged.
func pathExpired(k *KnownIdentity, now time.Time) bool {
	if k.Hops == 0 || k.PathLearnedAt.IsZero() {
		return false
	}
	age := now.Sub(k.PathLearnedAt)
	return age > PathTimeout || (k.PathUsedAt.IsZero() && age > UnusedPathLingerLeaf)
}

// UsePath records that we are about to send to destHash along its
// cached path, and reports whether that path is still fresh.
//
// SPEC §12.4.2: since RNS 1.6 a node drops a path nobody has used once
// it is 12 minutes old on a leaf and 1.75 hours on a transport node. A
// relay we learned a peer through will therefore have forgotten an
// unused path long before we would have, and HEADER_2 traffic we send
// it goes nowhere. An upstream leaf expires its own copy first and
// sends a §7.1 path request, which is the recovery the spec intends. So
// on an expired path we do the same: request a fresh path (which also
// rebuilds the relays' state) and report false. The caller still has the
// peer's keys and may send on the old route meanwhile.
func (t *Transport) UsePath(destHash []byte) bool {
	now := time.Now()
	t.mu.Lock()
	k := t.known[hex.EncodeToString(destHash)]
	if k == nil {
		t.mu.Unlock()
		return false
	}
	if pathExpired(k, now) {
		t.mu.Unlock()
		if err := t.RequestPath(destHash); err != nil {
			logAt(t.logger, LogDebug, "path? for expired path %x: %v", destHash[:4], err)
		}
		return false
	}
	k.PathUsedAt = now
	t.mu.Unlock()
	return true
}

// X25519Public returns the first 32 bytes of PublicKey — the X25519 half.
func (k *KnownIdentity) X25519Public() []byte { return k.PublicKey[:32] }

// EncryptionPublic returns the X25519 key an outbound token should be
// encrypted to: the peer's announced ratchet when they publish one,
// their long-term key otherwise (§3 step 2).
func (k *KnownIdentity) EncryptionPublic() []byte {
	if len(k.RatchetPub) == ratchetPrivLen {
		return append([]byte(nil), k.RatchetPub...)
	}
	return k.X25519Public()
}

// Ed25519Public returns the last 32 bytes of PublicKey.
func (k *KnownIdentity) Ed25519Public() []byte { return k.PublicKey[32:] }

// LocalDestination is a destination we own (typically our LXMF delivery
// destination). Inbound DATA packets matching DestHash are handed to OnPacket.
// OnPacket is called from the transport's dispatcher goroutine; if the
// callback is slow it should hand the packet off to its own goroutine.
//
// If Identity is non-nil, the transport emits a PROOF packet (SPEC §6.5)
// acknowledging every received CTX_NONE DATA packet so the sender's
// PacketReceipt can resolve and retransmits stop. This is non-optional for
// interop with upstream Reticulum clients.
//
// OnLinkPlaintext, when set, receives the decrypted payload of inbound
// link DATA packets sent on a Link established to this destination. The
// link handshake (LINKREQUEST -> LRPROOF) is handled automatically by
// the Transport using the supplied Identity.
type LocalDestination struct {
	DestHash        []byte
	Identity        *Identity
	OnPacket        func(p *Packet)
	OnLinkPlaintext func(plaintext []byte)

	// BuildAnnounce, if non-nil, is called when the Transport receives
	// a SPEC §7.2 path? request whose target_dest_hash matches this
	// destination. The returned announce is broadcast as a path-response
	// (SPEC §7.2 — same wire body as a regular announce, with
	// context=ContextPathResponse so transit relays can short-circuit
	// re-broadcast). Without this, leaf clients can't bootstrap a path
	// to this destination via path? — they'd have to wait up to one
	// announce_interval for our periodic announce to arrive.
	BuildAnnounce func(context byte) (*Packet, error)

	// LinkCost is the stamp cost this destination requires of inbound
	// LINKREQUESTs (SPEC §6.1.1), and should equal the cost its
	// announces carry (AnnounceOptions.LinkCost). Nil requires LRCost,
	// as an RNS 1.6.2 destination that never set one does; 0 accepts
	// unstamped requests. Clamped to LinkCostCap.
	LinkCost *float64
}

// AnnounceHandler is called for every verified inbound announce whose
// announce.NameHash matches AspectMatch. Returning false from AspectMatch
// keeps the handler quiet for that announce.
type AnnounceHandler interface {
	AspectMatch(nameHash []byte) bool
	OnAnnounce(a *Announce)
}

// NewTransport builds an idle transport. Add interfaces and register
// destinations/handlers, then call Run.
func NewTransport(logger Logger) *Transport {
	if logger == nil {
		logger = noopLogger{}
	}
	t := &Transport{
		known:                map[string]*KnownIdentity{},
		heard:                map[[IdentityHashLen]byte]int64{},
		locals:               map[string]*LocalDestination{},
		pathRequestsSent:     map[string]time.Time{},
		pathResponseTagsSeen: map[string]time.Time{},
		linkManager:          NewLinkManager(),
		segments:             newSegmentAssembler(),
		maxResourceSegments:  DefaultMaxResourceSegments,
		logger:               logger,
		rlog:                 newRateLimitedLogger(logger),
	}
	// A §10.11 assembly is keyed on the link that carries it and cannot
	// resume across links, so a torn-down link's retained segments are
	// dead weight against MaxRetainedSegmentBytes. Release them with
	// the link rather than waiting out the idle deadline — see
	// segmentAssembler.dropLink for why that gap is exploitable.
	//
	// The link's §6.8 Channel goes with it for the same reason: its
	// retransmit timers would otherwise keep firing at a link that can
	// never carry another packet.
	t.linkManager.onLinkTornDown = func(linkID []byte) {
		t.segments.dropLink(linkID)
		t.CloseChannel(linkID)
	}
	return t
}

// LinkManager returns the per-Transport LinkManager. Application layer
// (lxmf.Delivery) reads this to send via Link or to register per-link
// inbound callbacks. Returned manager is shared and thread-safe.
func (t *Transport) LinkManager() *LinkManager { return t.linkManager }

// RequestPath broadcasts an SPEC §7.1 path? request for the given target
// destination hash. Used when we receive a message from a sender whose
// announce we don't have — path-aware relays respond with a path-response
// announce carrying the sender's public key.
//
// Deduplicates per-target within PathRequestDedupWindow (60 s) so a noisy
// retransmitter doesn't make us flood the network.
//
// Returns nil silently when a request was suppressed by dedup; the caller
// should treat this method as fire-and-forget.
func (t *Transport) RequestPath(targetDestHash []byte) error {
	return t.RequestPathAfter(targetDestHash, PathRequestDedupWindow)
}

// RequestPathAfter is RequestPath for a caller that cannot wait out the
// default window: the request is suppressed only if one for this target went
// out less than minInterval ago. minInterval should not exceed
// PathRequestDedupWindow, after which the record of a request is swept.
//
// Each request carries a fresh random tag, so relays do not discard a repeat
// as a duplicate (SPEC §7.2.2).
func (t *Transport) RequestPathAfter(targetDestHash []byte, minInterval time.Duration) error {
	if len(targetDestHash) != IdentityHashLen {
		return fmt.Errorf("target dest_hash must be %d bytes", IdentityHashLen)
	}
	key := hex.EncodeToString(targetDestHash)

	t.mu.Lock()
	now := time.Now()
	// Sweep expired entries while we're holding the lock — bounds the map
	// at roughly the number of distinct targets contacted within the dedup
	// window. Without this, an attacker generating fresh source_hashes
	// could grow this map without bound.
	for k, ts := range t.pathRequestsSent {
		if now.Sub(ts) > PathRequestDedupWindow {
			delete(t.pathRequestsSent, k)
		}
	}
	if last, ok := t.pathRequestsSent[key]; ok && now.Sub(last) < minInterval {
		t.mu.Unlock()
		return nil
	}
	t.pathRequestsSent[key] = now
	t.mu.Unlock()

	pkt, err := BuildPathRequest(targetDestHash)
	if err != nil {
		return err
	}
	logAt(t.logger, LogDebug, "path? request for %s", key[:8])
	return t.Broadcast(pkt)
}

// AddInterface plugs an Interface into the dispatcher. Must be called
// before Run.
func (t *Transport) AddInterface(i Interface) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.interfaces = append(t.interfaces, i)
}

// RegisterLocal claims a destination hash for inbound delivery.
func (t *Transport) RegisterLocal(d *LocalDestination) error {
	if d == nil || d.OnPacket == nil || len(d.DestHash) != IdentityHashLen {
		return errors.New("invalid local destination")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.locals[hex.EncodeToString(d.DestHash)] = d
	return nil
}

// RegisterAnnounceHandler installs a handler for verified announces.
func (t *Transport) RegisterAnnounceHandler(h AnnounceHandler) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.announceHandlers = append(t.announceHandlers, h)
}

// Recall returns a snapshot of the cached KnownIdentity for a destination
// hash, or nil if we've never heard them announce.
//
// A snapshot because handleAnnounce updates the cached entry in place under
// t.mu, and callers read the result without it, often from other goroutines.
// A shallow copy is enough: every slice field is replaced on update, never
// written through.
func (t *Transport) Recall(destHash []byte) *KnownIdentity {
	t.mu.RLock()
	defer t.mu.RUnlock()
	k := t.known[hex.EncodeToString(destHash)]
	if k == nil {
		return nil
	}
	cp := *k
	return &cp
}

// Restore inserts a previously-verified KnownIdentity into the cache —
// used at startup to repopulate from a persistent store so a service
// restart doesn't have to wait for every peer to re-announce. Skips
// invalid entries (wrong-length DestHash or PublicKey) silently so a
// corrupt store can't crash the daemon. Deep-copies byte slices to
// avoid sharing storage with the caller.
func (t *Transport) Restore(k *KnownIdentity) {
	if k == nil ||
		len(k.DestHash) != IdentityHashLen ||
		len(k.PublicKey) != PublicKeyLen {
		return
	}
	// Re-derive the destination hash from the public key, exactly as
	// Announce.Verify does for live announces. The restore path feeds
	// the same cache that authorization keys off (source_hash -> admin
	// role), so accepting a stored pairing on trust would let anyone
	// who can write announces.json bind a victim's destination to an
	// attacker key — and first-announcer-wins would then PROTECT the
	// poisoned entry against the victim's real announce. The file is
	// 0600 and local, so this is defense in depth, but the data needed
	// to check is already in hand.
	if len(k.NameHash) == NameHashLen {
		idHash := sha256.Sum256(k.PublicKey)
		if !bytesEqual(DestinationHash(k.NameHash, idHash[:IdentityHashLen]), k.DestHash) {
			logAt(t.logger, LogWarn, "announce cache: refusing entry %x — dest_hash does not derive from its public key",
				k.DestHash[:4])
			return
		}
	}
	cp := &KnownIdentity{
		DestHash:   append([]byte(nil), k.DestHash...),
		PublicKey:  append([]byte(nil), k.PublicKey...),
		NameHash:   append([]byte(nil), k.NameHash...),
		AppData:    append([]byte(nil), k.AppData...),
		LastSeen:   k.LastSeen,
		LastRandom: append([]byte(nil), k.LastRandom...),
		RatchetPub: append([]byte(nil), k.RatchetPub...),
		Hops:       k.Hops,
		EmittedAt:  k.EmittedAt,
		StampValue: k.StampValue,

		PathLearnedAt: k.PathLearnedAt,
		PathUsedAt:    k.PathUsedAt,
	}
	if k.LinkCost != nil {
		lc := *k.LinkCost
		cp.LinkCost = &lc
	}
	if k.TransportID != nil {
		cp.TransportID = append([]byte(nil), k.TransportID...)
	}
	// A cache written before §4.7 stamps were stripped on receipt holds
	// app_data with the 18-byte trailer still on. Strip it the same way
	// a live announce would be, so applications never see it.
	if cp.LinkCost == nil && len(cp.NameHash) == NameHashLen {
		a := &Announce{DestHash: cp.DestHash, PublicKey: cp.PublicKey, NameHash: cp.NameHash, AppData: cp.AppData}
		if a.CheckStamp(announceStampRequired) == AnnounceStampValid {
			cp.AppData, cp.LinkCost, cp.StampValue = a.AppData, a.LinkCost, a.StampValue
		}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.known[hex.EncodeToString(cp.DestHash)] = cp
}

// KnownSnapshot returns a deep copy of every cached KnownIdentity.
// Used by the persistence layer to serialize the announce cache on
// startup or before shutdown without holding the Transport lock during
// disk I/O.
func (t *Transport) KnownSnapshot() []*KnownIdentity {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make([]*KnownIdentity, 0, len(t.known))
	for _, k := range t.known {
		cp := *k
		cp.DestHash = append([]byte(nil), k.DestHash...)
		cp.PublicKey = append([]byte(nil), k.PublicKey...)
		cp.NameHash = append([]byte(nil), k.NameHash...)
		cp.AppData = append([]byte(nil), k.AppData...)
		cp.LastRandom = append([]byte(nil), k.LastRandom...)
		if k.TransportID != nil {
			cp.TransportID = append([]byte(nil), k.TransportID...)
		}
		out = append(out, &cp)
	}
	return out
}

// Broadcast sends a packet on every interface. Errors per-interface are
// logged but don't abort the broadcast (other interfaces may still deliver).
func (t *Transport) Broadcast(p *Packet) error {
	wire, err := p.Pack()
	if err != nil {
		return err
	}
	t.noteLinkOutbound(p)
	t.mu.RLock()
	ifaces := append([]Interface(nil), t.interfaces...)
	t.mu.RUnlock()
	if len(ifaces) == 0 {
		return errors.New("transport: no interfaces")
	}
	var firstErr error
	for _, i := range ifaces {
		if err := i.Send(wire); err != nil {
			logAt(t.logger, LogWarn, "send failed: %v", err)
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

// Run blocks until ctx is cancelled, dispatching inbound packets from
// every registered interface.
func (t *Transport) Run(ctx context.Context) {
	t.mu.RLock()
	ifaces := append([]Interface(nil), t.interfaces...)
	t.mu.RUnlock()

	if len(ifaces) == 0 {
		logAt(t.logger, LogError, "transport.Run: no interfaces — nothing to dispatch")
		<-ctx.Done()
		return
	}

	// Fan-in: each interface gets a goroutine that pumps its Inbox into a
	// shared channel. Run blocks on the shared channel.
	type incoming struct {
		raw []byte
		via Interface
	}
	merged := make(chan incoming, 256)
	var wg sync.WaitGroup
	for _, i := range ifaces {
		wg.Add(1)
		go func(iface Interface) {
			defer wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case <-iface.Done():
					return
				case raw, ok := <-iface.Inbox():
					if !ok {
						return
					}
					select {
					case merged <- incoming{raw: raw, via: iface}:
					case <-ctx.Done():
						return
					}
				}
			}
		}(i)
	}

	for {
		select {
		case <-ctx.Done():
			wg.Wait()
			return
		case in := <-merged:
			t.dispatch(in.raw)
		}
	}
}

func (t *Transport) dispatch(raw []byte) {
	p, err := ParsePacket(raw)
	if err != nil {
		t.rlog.Limited(LogInfo, "packet-parse", "parse packet: %v", err)
		return
	}
	switch p.PacketType {
	case PacketAnnounce:
		t.handleAnnounce(p)
	case PacketData:
		if p.DestinationType == DestinationLink {
			t.handleLinkData(p)
			return
		}
		if p.DestinationType == DestinationPlain && isPathRequestDestHash(p.DestHash) {
			t.handlePathRequest(p)
			return
		}
		t.handleData(p)
	case PacketLinkRequest:
		t.handleLinkRequest(p)
	case PacketProof:
		if p.DestinationType == DestinationLink && p.Context == ContextLRProof {
			t.handleLRProof(p)
			return
		}
		if p.DestinationType == DestinationLink && p.Context == ContextResourcePRF {
			// RESOURCE_PRF — the receiver's final proof for one of our
			// outbound resources. Routed to the matching ResourceSender
			// by (link_id, resource_hash); a PRF for an unknown sender
			// is dropped silently (e.g. duplicate after we already
			// completed and unregistered).
			t.handleResourceProof(p)
			return
		}
		if p.DestinationType == DestinationLink && p.Context == ContextNone {
			// Explicit-form link DATA proof acknowledging an outbound
			// link DATA we sent as initiator. Validates the signature
			// against the responder's cached long-term Ed25519 pub and
			// signals the matching SendOverLink waiter.
			t.handleLinkProof(p)
			return
		}
		// Anything else is a plain packet proof — the receiver's
		// SPEC §6.5 acknowledgement of an opportunistic DATA packet we
		// broadcast. Resolves the matching RegisterPacketProofWaiter
		// waiter (Delivery.Send blocks on it); proofs nobody is waiting
		// for are dropped silently.
		t.handlePacketProof(p)
	}
}

// packetProofWaiter is one outstanding delivery-proof subscription. ch is
// buffered(1) and receives nil exactly once when a valid proof arrives.
type packetProofWaiter struct {
	fullHash []byte // 32-byte SHA-256 of the original packet's hashable part
	edPub    []byte // recipient's long-term Ed25519 public key
	ch       chan error
}

// RegisterPacketProofWaiter subscribes to the SPEC §6.5 delivery proof
// for an outbound DATA packet. packetHash is the full 32-byte SHA-256 of
// the packet's HashablePart (compute it BEFORE broadcasting and register
// first — a fast receiver can ack before Broadcast returns).
// recipientEd25519Pub verifies the proof signature.
//
// Returns the resolution channel and a cancel func the caller MUST
// invoke (defer) to release the slot. The channel receives nil when a
// valid proof arrives; it never receives a non-nil error today (invalid
// proofs are logged and ignored, since a forger must not be able to
// fail a send that the real recipient might still ack).
func (t *Transport) RegisterPacketProofWaiter(packetHash, recipientEd25519Pub []byte) (<-chan error, func(), error) {
	if len(packetHash) != sha256.Size {
		return nil, nil, fmt.Errorf("packet hash must be %d bytes, got %d", sha256.Size, len(packetHash))
	}
	if len(recipientEd25519Pub) != ed25519.PublicKeySize {
		return nil, nil, fmt.Errorf("recipient Ed25519 pub must be %d bytes, got %d", ed25519.PublicKeySize, len(recipientEd25519Pub))
	}
	key := hex.EncodeToString(packetHash[:IdentityHashLen])
	w := &packetProofWaiter{
		fullHash: append([]byte(nil), packetHash...),
		edPub:    append([]byte(nil), recipientEd25519Pub...),
		ch:       make(chan error, 1),
	}
	t.mu.Lock()
	if t.packetProofWaiters == nil {
		t.packetProofWaiters = map[string]*packetProofWaiter{}
	}
	t.packetProofWaiters[key] = w
	t.mu.Unlock()
	cancel := func() {
		t.mu.Lock()
		delete(t.packetProofWaiters, key)
		t.mu.Unlock()
	}
	return w.ch, cancel, nil
}

// handlePacketProof resolves a waiter registered via
// RegisterPacketProofWaiter. The proof's outer dest_hash is
// packet_hash[:16]; the body is length-dispatched between implicit
// (64B signature) and explicit (32B hash || 64B signature) forms per
// SPEC §6.5.1. The signature covers the FULL 32-byte packet hash.
func (t *Transport) handlePacketProof(p *Packet) {
	key := hex.EncodeToString(p.DestHash)
	t.mu.RLock()
	w := t.packetProofWaiters[key]
	t.mu.RUnlock()
	if w == nil {
		return // nobody waiting (not ours, duplicate, or already resolved+cancelled)
	}

	var sig []byte
	switch len(p.Data) {
	case ProofBodyImplicitLen:
		sig = p.Data
	case ProofBodyExplicitLen:
		if !bytesEqual(p.Data[:sha256.Size], w.fullHash) {
			t.rlog.Limited(LogInfo, "proof-mismatch", "packet proof for %x: explicit hash mismatch", p.DestHash[:4])
			return
		}
		sig = p.Data[sha256.Size:]
	default:
		t.rlog.Limited(LogInfo, "proof-badlen", "packet proof for %x: bad body length %d", p.DestHash[:4], len(p.Data))
		return
	}
	if !Validate(w.edPub, w.fullHash, sig) {
		// Log-and-ignore rather than failing the waiter: an invalid
		// proof from a third party must not mask a valid one the real
		// recipient may still send.
		t.rlog.Limited(LogInfo, "proof-badsig", "packet proof for %x: invalid signature", p.DestHash[:4])
		return
	}
	select {
	case w.ch <- nil:
	default: // already resolved (duplicate proof via a second path)
	}
}

// SetPathRequestStampEnforcement controls the SPEC §7.2.1 rule. With
// enforce true — the default, matching RNS 1.6.2, which applies it on
// leaves too — a path request for one of our destinations is answered
// only if it carries the requester's own stamp at PathRequestCost. The
// 32- and 48-byte unstamped forms, and a relay's 0xFF placeholder for
// one, go unanswered. With false, every well-formed request is
// answered, as RNS 1.6.1 did.
func (t *Transport) SetPathRequestStampEnforcement(enforce bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.prStampsLax = !enforce
}

// SetLinkRequestStampEnforcement controls the SPEC §6.1.1 responder
// rule. With enforce true — the default, matching RNS 1.6.2's
// LR_STAMPS_ENFORCED — a LINKREQUEST to one of our destinations whose
// X25519 key is not a stamp at that destination's LinkCost is ignored.
// With false, every well-formed request is answered, as RNS 1.6.1 did.
func (t *Transport) SetLinkRequestStampEnforcement(enforce bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.lrStampsLax = !enforce
}

// SetAnnounceStampEnforcement controls the SPEC §4.7 receive rule. With
// enforce true — the default, matching RNS 1.6.2's STAMPS_ENFORCED — an
// announce whose stamp is missing or below the required value is dropped
// before its signature is checked. With false, such an announce is
// accepted with app_data kept verbatim, trailer and all, as RNS 1.6.1
// did. required overrides the value demanded (DestinationCost, 23.5, by
// default, upstream's per-interface destination_cost); pass 0 to keep it.
func (t *Transport) SetAnnounceStampEnforcement(enforce bool, required float64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.announceStampsLax = !enforce
	if required > 0 {
		t.destinationCost = required
	}
}

func (t *Transport) handleAnnounce(p *Packet) {
	a, err := ParseAnnounce(p)
	if err != nil {
		t.rlog.Limited(LogInfo, "announce-parse", "announce parse: %v", err)
		return
	}
	// SPEC §4.7: the stamp is checked before the signature, as upstream
	// does — it is one SHA-256 against an Ed25519 verify, and announces
	// reach this point unauthenticated on the single dispatcher.
	t.mu.RLock()
	lax, required := t.announceStampsLax, t.destinationCost
	t.mu.RUnlock()
	if required == 0 {
		required = announceStampRequired
	}
	if st := a.CheckStamp(required); st != AnnounceStampValid && !lax {
		// Upstream drops these silently, counted as filtered rather
		// than as a protocol violation.
		t.rlog.Limited(LogDebug, "announce-stamp", "announce dropped: dest=%x %s (value %.2f, need %.2f, SPEC §4.7)", a.DestHash[:4], st, a.StampValue, required)
		return
	}
	if err := a.Verify(); err != nil {
		t.rlog.Limited(LogInfo, "announce-verify", "announce verify: %v", err)
		return
	}

	key := hex.EncodeToString(a.DestHash)
	now := time.Now()

	t.mu.Lock()
	prev := t.known[key]
	// Cheap replay-defence dedup: if the random_hash exactly matches what we
	// last saw, skip. SPEC §4.5 step 6.3 has a more elaborate cache; this
	// suffices for a leaf forwarder.
	if prev != nil && bytesEqual(prev.LastRandom, a.RandomHash) {
		// The same emission again. If our path to it has expired, a
		// path response carrying it is how a relay hands it back after
		// a §7.1 request, so re-learn the route from it (SPEC §12.4.2).
		if a.Context == ContextPathResponse && pathExpired(prev, now) {
			prev.Hops = a.Hops
			prev.TransportID = append([]byte(nil), a.TransportID...)
			if a.TransportID == nil {
				prev.TransportID = nil
			}
			prev.PathLearnedAt = now
			prev.PathUsedAt = time.Time{}
		}
		t.mu.Unlock()
		return
	}
	// SPEC §4.5 step 4 — first-announcer-wins. dest_hash is cryptographically
	// bound to the public key (the §4.5 step 3 recompute is verified before we
	// get here), so a *different* key cached under the same dest_hash can only
	// mean a 16-byte SHA-256 collision; reject rather than let a later announce
	// hijack the destination.
	if prev != nil && len(prev.PublicKey) > 0 && !bytesEqual(prev.PublicKey, a.PublicKey) {
		t.mu.Unlock()
		logAt(t.logger, LogWarn, "announce REJECTED: dest=%x already bound to a different public key (first-announcer-wins, SPEC §4.5)", a.DestHash[:4])
		return
	}
	// SPEC §4.5 step 6.3 / announce_prefilter: an announce whose signed
	// emission time is not STRICTLY newer than the one we hold is
	// dropped outright — not just denied the route. Letting it refresh
	// app_data and the ratchet meant a replayed older announce could roll
	// the peer's ratchet back or restore a stale stamp_cost, so that our
	// sends went out under-stamped and were dropped. An equal time with a
	// different random blob is a second emission in the same second,
	// which upstream refuses too (§4.1). Announces without a plausible
	// timestamp keep the old behaviour.
	if prev != nil && !prev.EmittedAt.IsZero() {
		if emitted, ok := plausibleEmittedAt(a); ok && !emitted.After(prev.EmittedAt) {
			t.mu.Unlock()
			t.rlog.Limited(LogDebug, "announce-stale", "announce dropped: dest=%x emitted %s, not newer than the %s we hold (SPEC §4.5)",
				a.DestHash[:4], emitted.UTC().Format(time.RFC3339), prev.EmittedAt.UTC().Format(time.RFC3339))
			return
		}
	}
	// Snapshot prior-state fields BEFORE we update prev so the post-unlock
	// log decision can tell "new identity" / "returning after a long gap"
	// from "routine periodic re-announce". Skips the log line for the
	// common case (a known peer announcing on schedule).
	//
	// A peer missing from the cache is not necessarily new: it may have
	// been evicted since it last announced, so fall back to `heard`
	// (AnnounceLogMemory explains why). Only a peer absent from both is
	// logged as new.
	heardBefore := prev != nil
	var prevLastSeen time.Time
	if prev != nil {
		prevLastSeen = prev.LastSeen
	}
	var heardKey [IdentityHashLen]byte
	copy(heardKey[:], a.DestHash)
	if ts, ok := t.heard[heardKey]; ok && prev == nil {
		heardBefore = true
		prevLastSeen = time.Unix(ts, 0)
	}
	t.noteHeardLocked(heardKey, now)
	if prev == nil {
		// Bound the map: when at capacity, evict the oldest entry —
		// preferring one that is NOT pinned.
		//
		// Plain oldest-first eviction treats a peer we depend on the
		// same as a stranger we will never message. On a busy public
		// hub that is actively harmful: a single hub can carry many
		// times more announcing peers than this cache holds (measured:
		// 7,606 peers against 4,096 slots), so a quiet group member is
		// evicted by stranger churn. Their next message then arrives
		// from an "unknown" sender, cannot be signature-verified, and
		// is dropped — while the sender sees a delivery proof and no
		// reply, because the proof is emitted before processing.
		//
		// Pinning keeps peers we actually serve resident. It cannot
		// wedge the cache: if every entry is pinned, we fall back to
		// evicting the oldest overall, so an over-large pinned set
		// degrades to the previous behaviour rather than blocking
		// inserts.
		if len(t.known) >= KnownIdentityCapacity {
			if k := t.oldestEvictableLocked(); k != "" {
				delete(t.known, k)
			}
		}
		prev = &KnownIdentity{}
		t.known[key] = prev
	}
	// Deep-copy every retained field. These slices alias the inbound
	// frame's backing array, so storing them directly pins the WHOLE
	// frame for the lifetime of the cache entry — KnownIdentityCapacity
	// bounds the entry count but nothing bounds the retained bytes. An
	// attacker signs their own announces, so oversized app_data sails
	// through verification. (TransportID below was already copied; the
	// inconsistency is what flagged this.)
	prev.DestHash = append([]byte(nil), a.DestHash...)
	prev.PublicKey = append([]byte(nil), a.PublicKey...)
	prev.NameHash = append([]byte(nil), a.NameHash...)
	prev.AppData = append([]byte(nil), a.AppData...)
	prev.LastSeen = now
	prev.LastRandom = append([]byte(nil), a.RandomHash...)
	// §7.3: a ratchet is published per announce and rotates on the
	// sender's cadence. An announce WITHOUT one clears the stored
	// value rather than keeping the last — a peer that stopped
	// publishing ratchets can no longer decrypt tokens encrypted to
	// one, so continuing to use it would silently black-hole them.
	prev.RatchetPub = append([]byte(nil), a.RatchetPub...)
	prev.LinkCost = nil
	if a.LinkCost != nil {
		lc := *a.LinkCost
		prev.LinkCost = &lc
	}
	prev.StampValue = a.StampValue

	// ROUTING STATE IS UNSIGNED. hops and transport_id come from the
	// outer packet header and are NOT covered by the announce
	// signature, yet they decide the next hop for everything we send to
	// this destination. The only replay guard above compares against
	// the IMMEDIATELY PREVIOUS random_hash, so an older captured
	// announce (different random_hash, validly signed) is accepted and
	// can install an attacker as the next hop — selective blackholing
	// and traffic-analysis positioning.
	//
	// Mitigation: only let routing state move FORWARD in signed time.
	// EmittedAt lives inside signed_data and cannot be forged, so a
	// replayed older announce keeps its right to refresh liveness but
	// loses the right to re-route us. Announces without a decodable
	// timestamp keep the previous behavior.
	acceptRouting := true
	if emitted, ok := plausibleEmittedAt(a); ok {
		if !prev.EmittedAt.IsZero() {
			acceptRouting = !emitted.Before(prev.EmittedAt)
		}
		if acceptRouting {
			prev.EmittedAt = emitted
		}
	}
	if acceptRouting {
		prev.PathLearnedAt = now
		prev.Hops = a.Hops
		if a.TransportID != nil {
			prev.TransportID = append([]byte(nil), a.TransportID...)
		} else {
			prev.TransportID = nil
		}
	}
	handlers := append([]AnnounceHandler(nil), t.announceHandlers...)
	t.mu.Unlock()

	// Keyed on name_hash, not on the shape of app_data (SPEC §4.6): we
	// listen promiscuously, so most announces here are not LXMF at all
	// and their app_data decodes to a convincing wrong name.
	//
	// Both lines go through the rate limiter. Remembering peers fixes the
	// churn, but a genuinely new identity costs an attacker nothing to
	// mint, so without a cap anyone on the hub could still drive this
	// line at whatever rate they can sign announces. The suppression
	// summary keeps the volume visible when the cap bites.
	switch {
	case !heardBefore:
		displayName := LXMFDisplayNameFromAnnounce(a)
		t.rlog.Limited(LogInfo, "announce-new", "announce verified (new): dest=%x name=%x hops=%d ctxFlag=%v display=%q", a.DestHash[:4], a.NameHash, a.Hops, a.ContextFlag, string(displayName))
	case now.Sub(prevLastSeen) >= AnnounceLogReturnThreshold:
		displayName := LXMFDisplayNameFromAnnounce(a)
		t.rlog.Limited(LogInfo, "announce-returning", "announce verified (returning after %s): dest=%x name=%x hops=%d display=%q", now.Sub(prevLastSeen).Round(time.Minute), a.DestHash[:4], a.NameHash, a.Hops, string(displayName))
	}
	for _, h := range handlers {
		if h.AspectMatch(a.NameHash) {
			h.OnAnnounce(a)
		}
	}
}

func (t *Transport) handleData(p *Packet) {
	t.mu.RLock()
	dest := t.locals[hex.EncodeToString(p.DestHash)]
	t.mu.RUnlock()
	if dest == nil {
		// Not for us; in a transit relay we'd forward — out of scope here.
		return
	}

	// SPEC §6.5: emit a PROOF packet ACK-ing the inbound DATA before any
	// application-layer processing, so the sender's PacketReceipt can
	// resolve quickly even if our handler is slow. Skipped if the local
	// destination didn't supply an identity (e.g. some unit-test setups).
	if dest.Identity != nil && p.Context == ContextNone && p.DestinationType == DestinationSingle {
		if proof, err := ProveOpportunistic(dest.Identity, p); err != nil {
			logAt(t.logger, LogError, "prove: %v", err)
		} else if err := t.Broadcast(proof); err != nil {
			logAt(t.logger, LogWarn, "proof broadcast: %v", err)
		}
	}

	dest.OnPacket(p)
}

// handleLinkRequest is invoked for inbound LINKREQUEST packets addressed
// to one of our local destinations. We mint an ephemeral X25519 keypair,
// derive session keys via DeriveLinkSessionKeys, build + broadcast the
// LRPROOF, and register the link as Active in the manager.
func (t *Transport) handleLinkRequest(p *Packet) {
	t.mu.RLock()
	dest := t.locals[hex.EncodeToString(p.DestHash)]
	t.mu.RUnlock()
	if dest == nil {
		return // LINKREQUEST not for us
	}
	if dest.Identity == nil {
		t.rlog.Limited(LogWarn, "linkreq-noidentity", "LINKREQUEST for local %x but no identity registered (cannot sign LRPROOF)", p.DestHash[:4])
		return
	}

	// SPEC §6.1.1: the initiator's X25519 key must be a stamp at this
	// destination's link cost. Checked before AcceptIncomingLinkRequest
	// does any key agreement or registers a link — one SHA-256 for a
	// stranger's packet, and the cheap gate against flooding the link
	// table. Upstream ignores a failing request silently (no LRPROOF).
	t.mu.RLock()
	lrLax := t.lrStampsLax
	t.mu.RUnlock()
	if !lrLax {
		req, err := ParseLinkRequest(p)
		if err != nil {
			t.rlog.Limited(LogInfo, "linkreq-parse", "LINKREQUEST parse: %v", err)
			return
		}
		cost := announceLinkCost(dest.LinkCost)
		if !LinkRequestStampValid(req, p.DestHash, cost) {
			t.rlog.Limited(LogDebug, "linkreq-stamp", "LINKREQUEST for %x refused: stamp value %.2f below %.2f (SPEC §6.1.1)",
				p.DestHash[:4], LinkRequestStampValue(req, p.DestHash), cost)
			return
		}
	}

	link, lrProof, err := t.linkManager.AcceptIncomingLinkRequest(p, dest.Identity, nil /* signalling */)
	if err != nil {
		logAt(t.logger, LogInfo, "AcceptIncomingLinkRequest: %v", err)
		return
	}
	// Wire the local destination's OnLinkPlaintext callback if it has one.
	link.mu.Lock()
	link.OnInboundData = dest.OnLinkPlaintext
	link.mu.Unlock()

	logAt(t.logger, LogInfo, "link established (responder): id=%x peer LRREQ from %x", link.ID[:4], p.DestHash[:4])
	t.broadcastWithRetransmits(lrProof, "LRPROOF")
}

// pathRequestWellKnownHash is the 16-byte well-known PLAIN destination
// path? requests are addressed to. Cached at package-init so we don't
// re-decode the hex on every inbound DATA packet.
var pathRequestWellKnownHash = mustDecodeHex(PathRequestDestHashHex)

func mustDecodeHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(fmt.Sprintf("invalid hex constant %q: %v", s, err))
	}
	return b
}

func isPathRequestDestHash(b []byte) bool {
	return bytes.Equal(b, pathRequestWellKnownHash)
}

// handlePathRequest is invoked for inbound DATA packets addressed to
// the well-known PLAIN path-request hash (SPEC §7.1). When the request
// targets one of our local destinations, we emit a path-response —
// a regular announce with context=ContextPathResponse — so the
// requester gets our public key + path table entry without waiting for
// our next periodic announce. Tag dedup (SPEC §7.2.2)
// prevents responding twice if the same request reaches us via
// multiple relays.
func (t *Transport) handlePathRequest(p *Packet) {
	// SPEC §7.2.1: only the 32-, 48- and 64-byte forms are valid, and the
	// tag sits at [16:32] or [32:48]. It is NOT the trailing 16 bytes: on
	// the 64-byte form those are the stamp extension, which on every
	// relayed unstamped request is the same 0xC1 0xFF placeholder, so
	// deduping on them suppressed every such request after the first.
	// Stamps are checked below, after the dedup, and enforced by default
	// as upstream leaves do since RNS 1.6.2 (SPEC §7.2.1, §7.2.6 step 3).
	req, err := ParsePathRequest(p.Data)
	if err != nil {
		return
	}
	target, tag := req.Target, req.Tag
	// unique_tag = destination_hash || tag (SPEC §7.2.2).
	tagKey := hex.EncodeToString(target) + hex.EncodeToString(tag)

	// RELEVANCE FIRST. On a shared public hub the overwhelming majority
	// of path requests target other people, and the dedup bookkeeping
	// below is only meaningful for requests we would actually answer.
	// Doing it before this check meant every path request on the wire
	// cost a full map scan under the transport-wide write lock — the
	// lock that Recall, Broadcast and handleData all contend on — so a
	// flood of requests for unrelated destinations degraded the whole
	// transport. It also let an attacker grow the map at will.
	t.mu.RLock()
	local, isOurs := t.locals[hex.EncodeToString(target)]
	t.mu.RUnlock()
	if !isOurs {
		return
	}

	t.mu.Lock()
	now := time.Now()
	// Sweep expired tags. Now bounded twice over: it only runs for
	// requests aimed at us, and the map is additionally capped below.
	for k, ts := range t.pathResponseTagsSeen {
		if now.Sub(ts) > PathResponseTagDedupWindow {
			delete(t.pathResponseTagsSeen, k)
		}
	}
	if last, ok := t.pathResponseTagsSeen[tagKey]; ok && now.Sub(last) < PathResponseTagDedupWindow {
		t.mu.Unlock()
		return // already responded recently
	}
	// Hard cap as a backstop: the sweep only removes EXPIRED entries, so
	// under a sustained flood the map still stabilises at
	// rate x window. Past the cap, drop the oldest entry rather than
	// letting an attacker size the map (and the sweep) at will.
	if len(t.pathResponseTagsSeen) >= MaxPathResponseTags {
		var oldestKey string
		var oldestAt time.Time
		for k, ts := range t.pathResponseTagsSeen {
			if oldestKey == "" || ts.Before(oldestAt) {
				oldestKey, oldestAt = k, ts
			}
		}
		delete(t.pathResponseTagsSeen, oldestKey)
	}
	t.pathResponseTagsSeen[tagKey] = now
	prLax := t.prStampsLax
	t.mu.Unlock()
	// SPEC §7.2.1: the stamp check follows the dedup, as upstream's
	// preprocess_inbound has it.
	if !prLax && !req.StampValidCost(PathRequestCost) {
		t.rlog.Limited(LogDebug, "path-request-stamp", "path? for %x dropped: no valid stamp (SPEC §7.2.1, enforced since RNS 1.6.2)", target[:4])
		return
	}
	if local.BuildAnnounce == nil {
		logAt(t.logger, LogWarn, "path? for %x but no BuildAnnounce on local destination — cannot respond", target[:4])
		return
	}
	pkt, err := local.BuildAnnounce(ContextPathResponse)
	if err != nil {
		logAt(t.logger, LogError, "build path-response announce: %v", err)
		return
	}
	logAt(t.logger, LogDebug, "path? answered for %x (tag %x)", target[:4], tag[:4])
	t.broadcastWithRetransmits(pkt, "path-response announce")
}

// handleLRProof feeds an inbound LRPROOF (responder -> initiator) to the
// LinkManager, which transitions a Pending link to Active. We use the
// responder's long-term Ed25519 pub from KnownIdentity (cached when
// they previously announced).
func (t *Transport) handleLRProof(p *Packet) {
	parsed, err := ParseLRProof(p)
	if err != nil {
		t.rlog.Limited(LogInfo, "lrproof-parse", "LRPROOF parse: %v", err)
		return
	}
	// We don't know the responder dest_hash from the LRPROOF outer header
	// (that's the link_id, not the responder's dest). So look up the
	// pending link to find which peer this proof is for.
	link := t.linkManager.Get(parsed.LinkID)
	if link == nil {
		t.rlog.Limited(LogInfo, "lrproof-unknown", "LRPROOF for unknown link_id %x", parsed.LinkID[:4])
		return
	}
	link.mu.Lock()
	peerDest := append([]byte(nil), link.peerDestHash...)
	link.mu.Unlock()
	if peerDest == nil {
		logAt(t.logger, LogInfo, "LRPROOF for link without peerDestHash (we were the responder?)")
		return
	}
	known := t.Recall(peerDest)
	if known == nil {
		logAt(t.logger, LogInfo, "LRPROOF received but responder %x not in known table — must have announced first", peerDest[:4])
		return
	}
	if _, err := t.linkManager.HandleLRProof(p, known.Ed25519Public()); err != nil {
		logAt(t.logger, LogInfo, "HandleLRProof: %v", err)
		return
	}
	logAt(t.logger, LogInfo, "link active (initiator): id=%x", parsed.LinkID[:4])

	// Upstream RNS: after the initiator validates the LRPROOF, it sends
	// an LRRTT packet to the responder carrying the measured RTT (a
	// msgpack-packed float). The responder uses receipt of this packet
	// to transition its link from HANDSHAKE to ACTIVE and fire the
	// link_established_callback. Without it, LXMRouter never calls
	// `link.set_resource_strategy(ACCEPT_APP)`, so any subsequent
	// RESOURCE_ADV we send is silently dropped at the receiver because
	// resource_strategy stays at the default ACCEPT_NONE.
	//
	// The body is the RTT we measured LINKREQUEST → LRPROOF
	// (HandleLRProof). It is load-bearing: the responder takes
	// max(its measurement, ours) and derives its §6.7.1 keepalive and
	// stale time from it, and our own keepalive comes from the same
	// value — so reporting what we measured keeps both ends' watchdogs
	// on the same cadence.
	if err := t.sendLRRTT(parsed.LinkID, link, link.RTT().Seconds()); err != nil {
		logAt(t.logger, LogWarn, "send LRRTT: %v", err)
	}

	// SPEC §6.6 LINKIDENTIFY: prove which identity is driving this link,
	// so the responder can route follow-up traffic (tap-back reactions,
	// reply-to fan-out replies) back to this destination instead of
	// inferring a target from LXMF body fields. Only emitted when an
	// initiator identity has been registered — keeps interop fallback
	// on the silent-link behavior for callers that haven't opted in.
	t.mu.RLock()
	initID := t.initiatorIdentity
	t.mu.RUnlock()
	if initID != nil {
		if err := t.sendLinkIdentify(parsed.LinkID, link, initID); err != nil {
			logAt(t.logger, LogWarn, "send LINKIDENTIFY: %v", err)
		}
	}
}

// SetInitiatorIdentity wires the identity used to sign SPEC §6.6
// LINKIDENTIFY packets on every link we initiate that reaches Active.
// Must be set before SendOverLink is exercised; nil restores the
// pre-v1.7 silent behavior where we never identify on a link (which
// means responders that route asynchronous follow-up traffic by
// LINKIDENTIFY-cached destination — e.g. mobile clients that want to
// send tap-back reactions back through fwdsvc rather than direct to
// the embedded LXMF sender — fall back to their own heuristics).
func (t *Transport) SetInitiatorIdentity(id *Identity) {
	t.mu.Lock()
	t.initiatorIdentity = id
	t.mu.Unlock()
}

// SetMaxResourceSegments bounds how many SPEC §10.11 segments a
// multi-segment Resource transfer may have, for both directions:
// an inbound advertisement claiming more is refused at
// openResourceReceiver before any receiver state is allocated, and
// SendSegmentedResourceOverLink refuses to emit more.
//
// The default is DefaultMaxResourceSegments (16). n = 1 refuses
// multi-segment transfers outright — the right setting for an
// application whose own send path cannot produce them, since it would
// otherwise be able to receive bodies it can never re-emit. Values
// above MaxAcceptedResourceSegments are clamped to it: that ceiling
// bounds memory an unauthenticated peer can claim and is not raisable
// by configuration. n <= 0 restores the default.
func (t *Transport) SetMaxResourceSegments(n int) {
	if n <= 0 {
		n = DefaultMaxResourceSegments
	}
	if n > MaxAcceptedResourceSegments {
		n = MaxAcceptedResourceSegments
	}
	t.mu.Lock()
	t.maxResourceSegments = n
	t.mu.Unlock()
}

// maxResourceSegmentsLimit reads the configured ceiling, defaulting
// lazily so a zero-value Transport behaves like a configured one.
func (t *Transport) maxResourceSegmentsLimit() int {
	t.mu.RLock()
	n := t.maxResourceSegments
	t.mu.RUnlock()
	if n <= 0 {
		return DefaultMaxResourceSegments
	}
	if n > MaxAcceptedResourceSegments {
		return MaxAcceptedResourceSegments
	}
	return n
}

// SetSegmentAssemblyTimeouts overrides how long a partial §10.11
// multi-segment transfer is retained: `idle` since the last segment
// landed, and `absolute` since the first. Non-positive values keep the
// current setting (DefaultSegmentAssemblyIdleTimeout /
// DefaultSegmentAssemblyMaxDuration).
//
// `idle` must exceed the worst-case single-segment transfer time
// (resourceTransferTimeout of a full segment, ~9m5s) or legitimate
// transfers expire mid-flight; `absolute` is what stops a peer pinning
// memory forever by dripping one segment per idle window.
func (t *Transport) SetSegmentAssemblyTimeouts(idle, absolute time.Duration) {
	if t.segments == nil {
		return
	}
	t.segments.setTimeouts(idle, absolute)
}

// sendLinkIdentify builds and broadcasts the post-handshake
// LINKIDENTIFY packet that tells the responder which identity (and
// therefore which destination) is driving the link. Snapshots the
// link's session keys under its mutex to avoid racing a concurrent
// close.
func (t *Transport) sendLinkIdentify(linkID []byte, link *Link, id *Identity) error {
	link.mu.Lock()
	signing := append([]byte(nil), link.Signing...)
	encryption := append([]byte(nil), link.Encryption...)
	link.mu.Unlock()
	if len(signing) == 0 || len(encryption) == 0 {
		return fmt.Errorf("link has no session keys")
	}
	pkt, err := BuildLinkIdentify(linkID, signing, encryption, id)
	if err != nil {
		return err
	}
	return t.Broadcast(pkt)
}

// sendLRRTT builds and broadcasts the post-handshake LRRTT packet.
// Snapshots the link's session keys under its mutex so we don't race
// a concurrent close.
func (t *Transport) sendLRRTT(linkID []byte, link *Link, rttSec float64) error {
	link.mu.Lock()
	signing := append([]byte(nil), link.Signing...)
	encryption := append([]byte(nil), link.Encryption...)
	link.mu.Unlock()
	if len(signing) == 0 || len(encryption) == 0 {
		return fmt.Errorf("link has no session keys")
	}
	pkt, err := BuildLinkRTT(linkID, signing, encryption, rttSec)
	if err != nil {
		return err
	}
	return t.Broadcast(pkt)
}

// handleLinkIdentify processes an inbound §6.7.6 LINKIDENTIFY and, on
// success, records the peer's public key on the link and notifies the
// application. Failures are logged and dropped: upstream simply leaves
// remote_identity unset, and the link stays usable either way.
func (t *Transport) handleLinkIdentify(p *Packet) {
	link, pubKey, err := t.linkManager.HandleLinkIdentify(p)
	if err != nil {
		logAt(t.logger, LogInfo, "link identify: %v", err)
		return
	}
	idHash := IdentityHashFromPublicKey(pubKey)
	logAt(t.logger, LogInfo, "link %x identified as %x (SPEC §6.7.6, verified)", link.ID[:4], idHash)
	if h := t.linkManager.remoteIdentifiedHandler(); h != nil {
		h(append([]byte(nil), link.ID...), append([]byte(nil), pubKey...))
	}
}

// TeardownLink closes a link and tells the peer, so the peer does not
// have to wait out its own watchdog before noticing (SPEC §6.7.2 step
// 4, and §6.7.3 for the packet).
//
// This is the close a consumer should use whenever it knows a link is
// finished — a session ending, a client being disconnected, a shutdown.
// LinkManager.CloseLink remains the silent form, for the handshake
// paths where there is no established link to send anything on.
//
// A failure to send is not a failure to close: the link is torn down
// locally either way, and the peer falls back to the watchdog exactly
// as it did before.
//
// The local consumer is told the §6.7.4 reason for a local close —
// INITIATOR_CLOSED if we initiated the link, DESTINATION_CLOSED if we
// were the responder (RNS/Link.py:782) — not TeardownTimeout: nothing
// timed out here, we decided. Only the watchdog reports TIMEOUT.
func (t *Transport) TeardownLink(linkID []byte) {
	l := t.linkManager.Get(linkID)
	if l == nil {
		return
	}
	t.teardownLink(linkID, LocalTeardownReason(l.IsInitiator()))
}

// teardownLink is TeardownLink with the §6.7.4 reason the local
// consumer should be told. It is unexported because the watchdog is
// the only caller with a reason other than "we closed it".
func (t *Transport) teardownLink(linkID []byte, reason byte) {
	l := t.linkManager.Get(linkID)
	if l == nil {
		return
	}
	l.mu.Lock()
	active := l.State == LinkActive
	signing, encryption := l.Signing, l.Encryption
	l.mu.Unlock()

	// Built before the close, because CloseLink zeroes the session keys
	// this packet is encrypted under.
	if active {
		if pkt, err := BuildLinkClose(linkID, signing, encryption); err != nil {
			logAt(t.logger, LogError, "build linkclose for %x: %v", linkID[:4], err)
		} else if err := t.Broadcast(pkt); err != nil {
			logAt(t.logger, LogWarn, "send linkclose for %x: %v", linkID[:4], err)
		}
	}
	t.linkManager.closeLink(linkID, reason)
}

// handleLinkClose processes an inbound §6.7.3 LINKCLOSE.
func (t *Transport) handleLinkClose(p *Packet) {
	link, reason, err := t.linkManager.HandleLinkClose(p)
	if err != nil {
		// Expected in normal operation: a retransmitted LINKCLOSE
		// arrives after the link is already gone. Logged rather than
		// ignored because an authentication failure looks the same
		// from here and is worth seeing.
		logAt(t.logger, LogInfo, "link close: %v", err)
		return
	}
	logAt(t.logger, LogInfo, "link %x closed by peer (SPEC §6.7.3, reason 0x%02x)", link.ID[:4], reason)
}

// handleLinkData processes inbound DATA packets addressed to a link_id.
// Decrypts via the LinkManager, emits the SPEC §6.5.6 explicit-form
// PROOF acknowledging the packet, then forwards plaintext to the link's
// OnInboundData callback (if set).
func (t *Transport) handleLinkData(p *Packet) {
	l := t.linkManager.Get(p.DestHash)
	if l != nil {
		isPing := p.Context == ContextKeepalive && len(p.Data) == 1 && p.Data[0] == keepalivePing
		l.mu.Lock()
		initiator := l.responderIdentity == nil && l.peerDestHash != nil
		// SPEC §6.7.1: an initiator discards an inbound 0xFF KEEPALIVE
		// before last_inbound is touched (RNS/Link.py:1051) — a ping
		// sent TO an initiator neither refreshes it nor gets a pong.
		if initiator && isPing {
			l.mu.Unlock()
			return
		}
		// §6.7.5 rule 1: every inbound packet on the link refreshes
		// last_inbound and pulls a STALE link back to normal.
		//
		// Gated on authentication, which upstream does not do: KEEPALIVE
		// bodies are unencrypted and RESOURCE parts carry no per-packet
		// MAC, so anyone who has seen a link_id can forge either. On a
		// link that has never carried an authenticated packet, letting
		// those refresh the watchdog would let an attacker hold a
		// responder link open indefinitely, defeating the stale close
		// that reclaims entries from the link table. An upstream peer
		// authenticates the link at once — the initiator's LRRTT is
		// encrypted, and the responder's LRPROOF is signed — so this
		// costs a real peer nothing. Encrypted contexts that arrive
		// before then refresh the clock themselves once they decrypt
		// (NoteInboundTraffic).
		if l.State == LinkActive && l.authenticated {
			l.noteInboundLocked(time.Now())
		}
		l.mu.Unlock()
	}

	if p.Context == ContextKeepalive {
		if l == nil {
			return
		}
		l.mu.Lock()
		isResponder := l.responderIdentity != nil
		pongDue := !time.Now().Before(l.lastOutboundLocked().Add(LinkKeepaliveForRTT(l.rtt)))
		active := l.State == LinkActive
		l.mu.Unlock()
		// SPEC §6.7.1: the responder answers a ping (0xFF) with a pong
		// (0xFE) only when it has sent nothing on the link for
		// `keepalive` seconds (RNS/Link.py:1252-1257). Any other traffic
		// we sent already refreshed the initiator's last_inbound. The
		// pong stays HEADER_1 — link packets route by link_table.
		if active && isResponder && pongDue && len(p.Data) == 1 && p.Data[0] == keepalivePing {
			pong, err := BuildLinkKeepalivePong(l.ID)
			if err != nil {
				logAt(t.logger, LogError, "build keepalive pong: %v", err)
				return
			}
			if err := t.Broadcast(pong); err != nil {
				logAt(t.logger, LogWarn, "keepalive pong broadcast: %v", err)
			}
		}
		return
	}
	switch p.Context {
	case ContextNone:
		// Fall through to the original direct-LXMF handler below.
	case ContextResourceADV, ContextResourceREQ, ContextResourceHMU,
		ContextResourceICL, ContextResourceRCL:
		// Resource control packets — bodies are link-encrypted (SPEC
		// §10.3 + upstream Packet.pack:212-215). Decrypt, then dispatch
		// by context. Resource part packets (ContextResource) are NOT
		// encrypted (raw slice of pre-encrypted blob) so they have
		// their own branch below.
		t.handleResourceControl(p)
		return
	case ContextResource:
		// RESOURCE part — body is a raw ciphertext slice, no per-
		// packet decrypt. The part doesn't carry resource_hash
		// in-band; we walk active receivers on this link and route
		// to whichever one has a matching map_hash slot. fwdsvc
		// usually has at most one inbound resource per link in
		// flight, so the walk is short.
		t.handleResourcePart(p)
		return
	case ContextChannel:
		// SPEC §6.8 — a message-typed stream message. Consumed here:
		// proved (§6.8.4), then ordered by the link's Channel and
		// dispatched by message type.
		t.handleChannel(p)
		return
	case ContextLRRTT:
		// SPEC §6.3 / §6.7.1 — the initiator's measured RTT, which sets
		// the responder's keepalive cadence.
		t.handleLRRTT(p)
		return
	case ContextRequest:
		// SPEC §11.1 — an over-Link RPC call. Consumed here: the
		// handler registry answers it, the application never sees the
		// raw frame.
		t.handleRequest(p)
		return
	case ContextResponse:
		// SPEC §11.2 — the answer to one of our outbound requests,
		// matched to its receipt by request_id.
		t.handleResponse(p)
		return
	case ContextLinkIdentify:
		// SPEC §6.7.6 — the initiator proving which long-term identity
		// drives this link. Consumed here, exactly as upstream consumes
		// it inside Link.receive() rather than surfacing the raw frame
		// to the application.
		t.handleLinkIdentify(p)
		return
	case ContextLinkClose:
		// SPEC §6.7.3 — the peer tearing the link down cleanly.
		// Consumed here, as upstream consumes it inside Link.receive().
		//
		// Without this branch a clean teardown fell through to the
		// default below and was discarded, so both sides waited out
		// their own watchdogs — and a consumer holding per-link state
		// went on believing a departed peer was present for as long as
		// that took.
		t.handleLinkClose(p)
		return
	default:
		// Other contexts (REQUEST/RESPONSE/etc) — out of scope for fwdsvc.
		return
	}

	_, link, err := t.linkManager.HandleLinkData(p)
	if err != nil {
		logAt(t.logger, LogInfo, "link data: %v", err)
		return
	}

	// Emit the explicit-form link DATA proof BEFORE returning so the
	// sender's PacketReceipt can resolve quickly. (SPEC §6.5.6 — without
	// this the sender retransmits and eventually tears the link down.)
	t.proveLinkPacket(link, p)
}

// proveLinkPacket emits the explicit-form link proof for an inbound
// link packet (SPEC §6.5.6, RNS/Link.py prove_packet): packet_hash ||
// Ed25519 signature over it, as a PROOF addressed to the link_id.
//
// Two paths depending on which side of the handshake we are:
//
//	responder side (responderIdentity != nil): sign with our
//	destination identity's long-term Ed25519 priv per upstream
//	RNS/Link.py:279. The initiator validates against our long-term
//	pub (it cached that pub when it looked us up to send the
//	LINKREQUEST).
//
//	initiator side (initiatorEd25519Priv != nil): sign with the
//	ephemeral Ed25519 priv we generated at link-creation time. The
//	responder validates against the ephemeral pub bytes carried in
//	the LINKREQUEST body (which it already parsed and verified).
//
// A link should always have exactly one of these set; if neither
// (test paths constructing Links manually), we skip and log.
func (t *Transport) proveLinkPacket(link *Link, p *Packet) {
	link.mu.Lock()
	signer := link.responderIdentity
	initPriv := link.initiatorEd25519Priv
	linkID := link.ID
	link.mu.Unlock()

	var sign func([]byte) []byte
	switch {
	case signer != nil:
		sign = signer.Sign
	case initPriv != nil:
		sign = func(msg []byte) []byte { return ed25519.Sign(initPriv, msg) }
	default:
		logAt(t.logger, LogWarn, "link PROOF skipped: no signing key for link=%x", linkID[:4])
		return
	}
	proof, err := BuildLinkProof(linkID, sign, p)
	if err != nil {
		logAt(t.logger, LogError, "build link proof: %v", err)
		return
	}
	t.broadcastWithRetransmits(proof, "link DATA PROOF")
}

// broadcastWithRetransmits emits a packet immediately and re-emits it 2
// more times with growing delays (~250ms and ~1s after the initial).
// Defends against single-packet loss on multi-hop relay paths where
// LRPROOF or link DATA PROOF dropping forces the peer into a 30s+
// link-establishment retry. Duplicates are harmless: receivers dedup
// via packet_hashlist (RNS/Transport.py:1317-1325) so the 2nd and 3rd
// copies are silently filtered.
//
// Cost is bounded — at most 3 packets per inbound LRREQ or link DATA,
// firing on the same-process dispatcher's response path. The
// retransmit goroutine exits within ~1s; concurrent retransmits across
// many simultaneous links are independent and lightweight.
//
// `label` is just for the diagnostic log line on broadcast failure.
func (t *Transport) broadcastWithRetransmits(pkt *Packet, label string) {
	if err := t.Broadcast(pkt); err != nil {
		logAt(t.logger, LogWarn, "broadcast %s: %v", label, err)
		return
	}
	// Bound the retransmit fleet. This fires once per inbound
	// LINKREQUEST, path request and link DATA, so without a ceiling a
	// packet flood spawns goroutines without limit — each also emitting
	// 3 outbound packets for 1 inbound, i.e. a reflection amplifier
	// pointed at the shared hub. Worse, every one of them contends on
	// the connection write mutex where a write can hold for up to
	// tcpWriteTimeout, so against a slow peer they accumulate far faster
	// than they drain.
	//
	// Past the ceiling we simply skip the retransmits: they are a
	// best-effort delivery aid (SPEC §6.5 tolerates loss — the peer
	// retries), so shedding them under load is strictly better than
	// unbounded goroutine growth.
	if !t.retransmitSlots.acquire() {
		return
	}
	go func() {
		defer t.retransmitSlots.release()
		time.Sleep(250 * time.Millisecond)
		if err := t.Broadcast(pkt); err != nil {
			logAt(t.logger, LogWarn, "retransmit %s (1/2): %v", label, err)
		}
		time.Sleep(750 * time.Millisecond)
		if err := t.Broadcast(pkt); err != nil {
			logAt(t.logger, LogWarn, "retransmit %s (2/2): %v", label, err)
		}
	}()
}

// MaxConcurrentRetransmits caps in-flight retransmit goroutines. Each
// lives ~1s, so this also caps the retransmit rate at roughly
// MaxConcurrentRetransmits per second.
const MaxConcurrentRetransmits = 64

// slotLimiter is a non-blocking counting semaphore.
type slotLimiter struct {
	mu    sync.Mutex
	inUse int
	max   int
}

func (s *slotLimiter) acquire() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.max <= 0 {
		s.max = MaxConcurrentRetransmits
	}
	if s.inUse >= s.max {
		return false
	}
	s.inUse++
	return true
}

func (s *slotLimiter) release() {
	s.mu.Lock()
	if s.inUse > 0 {
		s.inUse--
	}
	s.mu.Unlock()
}

// Sentinel errors returned by SendOverLink so callers can branch on
// failure mode (timeout vs. peer-unknown vs. handshake failure) without
// string-matching.
var (
	ErrLinkPeerUnknown      = errors.New("link send: peer has not announced; cannot open link")
	ErrLinkHandshakeTimeout = errors.New("link send: LRPROOF did not arrive before timeout")
	ErrLinkProofTimeout     = errors.New("link send: link DATA proof did not arrive before timeout")
	ErrLinkSendFailed       = errors.New("link send: broadcast failed")
)

// DefaultLinkSendTimeout is the per-call ceiling for the entire
// SendOverLink operation: handshake (if any) + DATA broadcast + proof
// wait. Chosen to absorb a 2-hop relay round-trip on a slow LoRa segment
// without giving up too eagerly. Override per call by passing a smaller
// timeout when the caller knows the peer is direct.
const DefaultLinkSendTimeout = 30 * time.Second

// SendOverLink delivers `plaintext` to `responderDestHash` over a
// Reticulum Link, opening one lazily if no Active link to that peer
// exists. Blocks until the responder's explicit-form link DATA proof
// arrives, or until `timeout` elapses.
//
// Returns nil on successful proof receipt. ErrLinkPeerUnknown if the
// responder has never announced. ErrLinkHandshakeTimeout if the
// LINKREQUEST/LRPROOF round-trip doesn't complete in time.
// ErrLinkProofTimeout if the DATA went out but no proof returned.
//
// Concurrent SendOverLink calls to the same peer that find no Active
// link will each open their own Link — wasteful but not broken; PR3
// adds coalescing. Concurrent calls on the SAME Link are serialized
// inside the link's pendingProofs map (each send registers under its
// own packet_hash) and may proceed in parallel.
//
// A payload too large for one link DATA packet goes as a §10 Resource;
// past MaxEfficientSize, as a §10.11 multi-segment one. A Resource the
// responder refuses returns ErrResourceRejected.
func (t *Transport) SendOverLink(responderDestHash []byte, plaintext []byte, timeout time.Duration) error {
	return t.SendOverLinkWithOptions(responderDestHash, plaintext, timeout, LinkSendOptions{})
}

// LinkSendOptions tunes SendOverLinkWithOptions. The zero value is
// SendOverLink.
type LinkSendOptions struct {
	// ResourceAppFlag sets the application flag `a` (ResourceFlagApp,
	// SPEC §10.4) on the advertisement of every segment IF the payload
	// goes as a Resource. A payload small enough for one link DATA packet
	// has no advertisement and is unaffected — the same as upstream,
	// where the flag is a Resource constructor argument. LXMF sets it for
	// a PROPAGATED upload (LXMF/LXMessage.py __as_resource).
	ResourceAppFlag bool
}

// SendOverLinkWithOptions is SendOverLink with LinkSendOptions.
func (t *Transport) SendOverLinkWithOptions(responderDestHash []byte, plaintext []byte, timeout time.Duration, opts LinkSendOptions) error {
	if len(responderDestHash) != IdentityHashLen {
		return fmt.Errorf("responder dest_hash must be %d bytes, got %d", IdentityHashLen, len(responderDestHash))
	}
	if timeout <= 0 {
		timeout = DefaultLinkSendTimeout
	}
	deadline := time.Now().Add(timeout)

	link, err := t.acquireLinkTo(responderDestHash, deadline)
	if err != nil {
		return err
	}

	// Snapshot session keys + peer-pub under the link mutex so a
	// concurrent teardown can't race with our broadcast.
	link.mu.Lock()
	if link.State != LinkActive {
		state := link.State
		link.mu.Unlock()
		return fmt.Errorf("link send: link state is %s, want active", state)
	}
	signing := append([]byte(nil), link.Signing...)
	encryption := append([]byte(nil), link.Encryption...)
	linkID := append([]byte(nil), link.ID...)
	link.mu.Unlock()

	// Size-driven dispatch: payloads that don't fit one Link DATA
	// packet (LinkMDU = 431 bytes plaintext) MUST go via the SPEC §10
	// Resource transfer protocol. Stuffing them into a single oversize
	// link DATA packet causes the receiver to drop them at MTU and
	// the proof never returns — that's the operator's "5/5 retries"
	// failure mode v1.3.x is built to fix.
	if len(plaintext) > LinkMDU {
		var transportID []byte
		if known := t.Recall(responderDestHash); known != nil {
			transportID = known.TransportID
		}
		// A Resource transfer of this size needs far longer than the
		// caller's link-DATA timeout (the handshake already completed
		// under the original deadline). Extend the deadline to a
		// size-proportional budget so a multi-minute ~1 MiB transfer
		// isn't cut off mid-stream.
		if d := time.Now().Add(resourceTransferTimeout(len(plaintext))); d.After(deadline) {
			deadline = d
		}
		ctx, cancel := context.WithDeadline(context.Background(), deadline)
		defer cancel()
		var flags byte
		if opts.ResourceAppFlag {
			flags |= ResourceFlagApp
		}
		// Segmented, so a body past MaxEfficientSize goes as a §10.11
		// split resource the way upstream sends it, instead of failing
		// the single-segment part cap. At or under MaxEfficientSize this
		// is the plain single Resource it always was.
		err := t.SendSegmentedResourceOverLinkWithFlags(ctx, link, plaintext, transportID, flags)
		// On timeout, tear down the cached link. A timeout almost always
		// means the responder no longer knows this link_id (peer
		// restarted, link expired on their side, or kept-alive missed).
		// Without explicit teardown we'd reuse the stale link on every
		// outbound-queue retry, hitting the same silent-drop on the
		// peer's side and burning the entire retry budget. Closing
		// forces acquireLinkTo to handshake fresh on the next attempt.
		if err != nil && (errors.Is(err, ErrResourceTimeout) || errors.Is(err, context.DeadlineExceeded)) {
			t.linkManager.CloseLink(link.ID)
			logAt(t.logger, LogInfo, "torn down stale outbound link %x after Resource timeout", link.ID[:4])
		}
		return err
	}

	dataPkt, err := BuildLinkDataPacket(linkID, signing, encryption, plaintext)
	if err != nil {
		return fmt.Errorf("link send: build DATA: %w", err)
	}

	// Link DATA stays HEADER_1 even for multi-hop peers. Upstream RNS
	// routes link DATA via link_table (keyed on link_id), not path_table,
	// and relays forward link DATA UNCHANGED — they don't strip a
	// transport_id like they do for path_table forwarding. If we set
	// transport_id here, the relay forwards the HEADER_2 packet to the
	// final hop with transport_id intact, and the receiver's
	// packet_filter drops it as "for other transport instance" (RNS
	// Transport.py:1283-1285). Upstream's own Packet(link, data,
	// context=RESOURCE_ADV) constructor defaults to HEADER_1 + no
	// transport_id — we mirror that.

	// Compute the packet_hash the responder will sign. MUST use the SAME
	// hashable_part the responder sees — HashablePart is invariant under
	// HEADER_1↔HEADER_2 (it strips the transport_id slot), so this works
	// identically for direct and multi-hop peers.
	hashable, err := dataPkt.HashablePart()
	if err != nil {
		return fmt.Errorf("link send: hashable: %w", err)
	}
	digest := sha256SumLen32(hashable)
	hashHex := hex.EncodeToString(digest[:])

	// Register the waiter BEFORE broadcasting. If the responder is fast
	// enough to ack before we broadcast returns, the dispatcher would
	// otherwise drop the proof on the floor.
	waiter := link.registerProofWaiter(hashHex)
	defer link.clearProofWaiter(hashHex)

	if err := t.Broadcast(dataPkt); err != nil {
		return fmt.Errorf("%w: %v", ErrLinkSendFailed, err)
	}

	remaining := time.Until(deadline)
	if remaining <= 0 {
		return ErrLinkProofTimeout
	}
	timer := time.NewTimer(remaining)
	defer timer.Stop()
	select {
	case proofErr := <-waiter:
		return proofErr
	case <-timer.C:
		// Same staleness logic as the Resource path above: tear down
		// the cached link so the next retry handshakes fresh instead of
		// burning more attempts on a link the peer no longer knows.
		t.linkManager.CloseLink(link.ID)
		logAt(t.logger, LogInfo, "torn down stale outbound link %x after DATA proof timeout", link.ID[:4])
		return ErrLinkProofTimeout
	}
}

// acquireLinkTo returns an Active Link to peer. Reuses an existing
// Active link if one exists; otherwise opens a new one and waits for
// the LRPROOF to arrive. `deadline` bounds the handshake wait.
//
// If the responder is multi-hop (KnownIdentity.TransportID set from a
// HEADER_2 announce that arrived via a relay), the LINKREQUEST is
// emitted as HEADER_2 with that transport_id so transit relays can
// route it to the responder. The link_id derivation is invariant under
// HEADER_1↔HEADER_2 conversion (HashablePart strips the transport_id
// slot — see packet.go), so both sides agree on the link_id either way.
func (t *Transport) acquireLinkTo(responderDestHash []byte, deadline time.Time) (*Link, error) {
	if existing := t.linkManager.ActiveTo(responderDestHash); existing != nil {
		return existing, nil
	}
	known := t.Recall(responderDestHash)
	if known == nil {
		return nil, ErrLinkPeerUnknown
	}

	// SPEC §6.1.1: stamp at the cost the responder announced, or at
	// LRCost when it announced none — an RNS 1.6.2 responder requires
	// that much of every destination and ignores anything less.
	cost := defaultLinkCost()
	if known.LinkCost != nil {
		cost = *known.LinkCost
	}
	stampCtx, cancel := context.WithDeadline(context.Background(), deadline)
	link, lrReq, err := t.linkManager.StartLinkAsInitiatorStamped(stampCtx, responderDestHash, nil /* signalling */, cost)
	cancel()
	if err != nil && !time.Now().Before(deadline) {
		// The caller's deadline ran out while we were still grinding:
		// to them that is a handshake timeout like any other.
		return nil, fmt.Errorf("%w: %w", ErrLinkHandshakeTimeout, err)
	}
	if err != nil {
		return nil, fmt.Errorf("start link: %w", err)
	}
	t.UsePath(responderDestHash)
	applyMultihopRouting(lrReq, known.TransportID)
	// request_time for the §6.7.1 RTT (RNS/Link.py:416). Recorded at
	// the broadcast, not at link creation, so time spent building the
	// request does not inflate the RTT.
	link.mu.Lock()
	link.requestSentAt = time.Now()
	link.mu.Unlock()
	if err := t.Broadcast(lrReq); err != nil {
		t.linkManager.CloseLink(link.ID)
		return nil, fmt.Errorf("%w: broadcast LINKREQUEST: %v", ErrLinkSendFailed, err)
	}

	remaining := time.Until(deadline)
	if remaining <= 0 {
		t.linkManager.CloseLink(link.ID)
		return nil, ErrLinkHandshakeTimeout
	}
	cancelled := make(chan struct{})
	timer := time.AfterFunc(remaining, func() { close(cancelled) })
	defer timer.Stop()

	if err := link.AwaitActive(cancelled); err != nil {
		// Whether we timed out or got a closed link, drop it from the
		// manager so a retry doesn't trip over a Pending stub.
		t.linkManager.CloseLink(link.ID)
		if !timer.Stop() && time.Now().After(deadline) {
			return nil, ErrLinkHandshakeTimeout
		}
		return nil, fmt.Errorf("link handshake: %w", err)
	}
	return link, nil
}

// handleLinkProof is invoked for inbound PROOF packets whose outer
// header has dest_type=LINK and context=NONE — the explicit-form link
// DATA proof a responder emits to ack our outbound link DATA. Validates
// the signature against the responder's cached long-term Ed25519 pub
// and signals the matching pendingProofs waiter (if any).
//
// Logged-but-not-errored on failure: dispatcher must keep going.
func (t *Transport) handleLinkProof(p *Packet) {
	link := t.linkManager.Get(p.DestHash)
	if link == nil {
		t.rlog.Limited(LogInfo, "linkproof-unknown", "link DATA proof for unknown link_id %x", p.DestHash[:4])
		return
	}
	link.mu.Lock()
	peerPub := link.peerEd25519Pub
	link.mu.Unlock()
	if peerPub == nil {
		// Responder side — they emit proofs but don't validate them. Or
		// a still-Pending initiator that somehow received a proof first
		// (shouldn't happen).
		return
	}

	packetHash, err := ValidateLinkProof(p, peerPub)
	if err != nil {
		t.rlog.Limited(LogInfo, "linkproof-reject", "link DATA proof reject: %v", err)
		return
	}
	// A verified proof is life from the peer: upstream's last_proof
	// (RNS/Packet.py:470) is part of the §6.7.1 watchdog anchor.
	now := time.Now()
	link.mu.Lock()
	link.lastProof = now
	link.LastActivity = now
	link.stale = false
	link.mu.Unlock()
	// §6.8.4: a proof of one of our CHANNEL envelopes settles it in the
	// channel's TX ring.
	if c := t.channelFor(link.ID); c != nil && c.packetDelivered(packetHash) {
		return
	}
	if !link.signalProof(hex.EncodeToString(packetHash), nil) {
		// No waiter — proof for a packet we didn't track (e.g. a
		// duplicate ack, or an ack that arrived after our wait timed
		// out). Logged at debug-equivalent so an operator chasing
		// retransmits can see them.
		logAt(t.logger, LogDebug, "link DATA proof: no waiter for packet_hash %x (link=%x)", packetHash[:4], link.ID[:4])
	}
}

// sha256SumLen32 is a tiny helper that wraps sha256.Sum256 so callers
// don't need an extra import for one line.
func sha256SumLen32(b []byte) [32]byte { return sha256.Sum256(b) }

// applyMultihopRouting promotes a HEADER_1 broadcast packet to HEADER_2
// network-transport with the given transport_id, so transit relays can
// route it to a multi-hop peer. No-op when transportID is empty (the
// peer announced directly).
//
// Mutates the packet in place. The caller MUST have computed link_id /
// packet_hash from a HEADER_1 form OR be aware that HashablePart is
// invariant under HEADER_1↔HEADER_2 conversion (the transport_id slot
// is stripped before hashing — see packet.go HashablePart).
func applyMultihopRouting(p *Packet, transportID []byte) {
	if len(transportID) != IdentityHashLen {
		return
	}
	p.HeaderType = HeaderType2
	p.TransportType = NetworkTransport
	p.TransportID = append([]byte(nil), transportID...)
}

// Link lifetime defaults. The §6.7 keepalive and stale timing is NOT
// configured here — it is derived per link from the measured RTT, as
// upstream derives it (see link_watchdog.go). These knobs bound it:
//
//   - DefaultLinkKeepaliveInterval caps the interval at which an
//     initiator pings. It equals upstream's KEEPALIVE_MAX, so by default
//     the RTT-derived interval is used unchanged; a smaller value only
//     makes us ping more often than upstream would, never less.
//   - DefaultLinkIdleTimeout is a backstop that closes a link nothing
//     authenticated has arrived on for that long. It matches LXMF's
//     LINK_MAX_INACTIVITY (20 min, LXMF/LXMRouter.py). With the §6.7.2
//     stale close in place (at most 2 × 360s + 5s of silence) it fires
//     only when configured shorter than that.
//   - DefaultLinkSweepInterval is the watchdog's resolution. Upstream's
//     watchdog never sleeps longer than WATCHDOG_MAX_SLEEP = 5s, the
//     shortest keepalive is 5s and the stale grace is 5s, so the sweep
//     must run well inside that.
//
// All can be overridden per-Transport via SetLinkLifetime.
const (
	DefaultLinkKeepaliveInterval = LinkKeepaliveMax
	DefaultLinkIdleTimeout       = 20 * time.Minute
	DefaultLinkSweepInterval     = time.Second
)

// linkLifetime carries the configurable timing for the link sweeper.
// Held inside Transport; immutable after Run starts to avoid surprises.
type linkLifetime struct {
	keepalive time.Duration
	idle      time.Duration
	sweep     time.Duration
}

// SetLinkLifetime overrides the default keepalive-cap/idle/sweep
// parameters. Must be called before RunLinkSweeper. Zero values keep
// the defaults.
//
// keepalive caps the initiator's ping interval; the interval actually
// used is min(keepalive, the link's RTT-derived §6.7.1 interval). It
// does not change when a link goes stale — that is always
// 2 × the RTT-derived interval, matching what the peer expects.
func (t *Transport) SetLinkLifetime(keepalive, idle, sweep time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.lifetime == nil {
		t.lifetime = &linkLifetime{}
	}
	if keepalive > 0 {
		t.lifetime.keepalive = keepalive
	}
	if idle > 0 {
		t.lifetime.idle = idle
	}
	if sweep > 0 {
		t.lifetime.sweep = sweep
	}
}

// RunLinkSweeper runs the SPEC §6.7 link watchdog over every Active
// link, once per sweep interval:
//  1. On initiator-side links, emits a 0xFF KEEPALIVE when keepalive
//     has passed since the peer was last heard from or since we last
//     sent anything, and we have not pinged within keepalive (§6.7.1).
//  2. Marks a link STALE after 2 × keepalive of inbound silence, and
//     closes it with TeardownTimeout — sending LINKCLOSE — if nothing
//     arrives within LinkStaleGrace (§6.7.2).
//  3. Closes any link idle longer than the idle backstop.
//
// Run as a goroutine alongside Transport.Run. Returns when ctx is done.
func (t *Transport) RunLinkSweeper(ctx context.Context) {
	sweepInterval := t.ensureLifetime().sweep

	tick := time.NewTicker(sweepInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			t.sweepLinks()
		}
	}
}

// ensureLifetime fills in any unset lifetime parameter with its default
// and returns a copy of the result.
//
// Both RunLinkSweeper and sweepLinks go through it. sweepLinks is
// documented as directly drivable by tests, and a Transport that has
// never run the sweeper has no lifetime struct at all — it is built
// lazily — so reading t.lifetime.idle there dereferenced nil on exactly
// the call pattern the doc invites.
func (t *Transport) ensureLifetime() linkLifetime {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.lifetime == nil {
		t.lifetime = &linkLifetime{}
	}
	if t.lifetime.keepalive == 0 {
		t.lifetime.keepalive = DefaultLinkKeepaliveInterval
	}
	if t.lifetime.idle == 0 {
		t.lifetime.idle = DefaultLinkIdleTimeout
	}
	if t.lifetime.sweep == 0 {
		t.lifetime.sweep = DefaultLinkSweepInterval
	}
	return *t.lifetime
}

// sweepLinks is one pass of the link watchdog. Exposed so tests can
// drive it deterministically without depending on the ticker.
//
// It mirrors the ACTIVE and STALE branches of upstream's
// __watchdog_job (RNS/Link.py:857-879); the PENDING/HANDSHAKE branches
// are handled by acquireLinkTo's handshake deadline instead.
func (t *Transport) sweepLinks() {
	lifetime := t.ensureLifetime()
	t.sweepLinksAt(time.Now(), lifetime.keepalive, lifetime.idle)
}

func (t *Transport) sweepLinksAt(now time.Time, pingCap, idle time.Duration) {
	type action struct {
		linkID    []byte
		keepalive bool
		close     bool
		why       string
	}
	var actions []action

	t.linkManager.mu.Lock()
	for _, l := range t.linkManager.links {
		l.mu.Lock()
		if l.State != LinkActive {
			l.mu.Unlock()
			continue
		}
		linkID := append([]byte(nil), l.ID...)
		isInitiator := l.responderIdentity == nil && l.peerDestHash != nil
		keepalive := LinkKeepaliveForRTT(l.rtt)
		staleTime := keepalive * LinkStaleFactor
		anchor := l.staleAnchorLocked()

		switch {
		case l.stale:
			// §6.7.2: the grace window passed with no inbound packet
			// (any inbound clears l.stale). Close as TIMEOUT.
			if !now.Before(l.staleSince.Add(LinkStaleGrace)) {
				actions = append(actions, action{linkID: linkID, close: true, why: "stale"})
			}
		case now.Sub(l.LastActivity) >= idle:
			actions = append(actions, action{linkID: linkID, close: true, why: "idle"})
		default:
			ping := keepalive
			if pingCap > 0 && pingCap < ping {
				ping = pingCap
			}
			// §6.7.1: keepalive is due when `keepalive` has passed since
			// the anchor OR since our last outbound, and — initiator
			// only — we have not pinged within it.
			due := !now.Before(anchor.Add(ping)) || !now.Before(l.lastOutboundLocked().Add(ping))
			if due && isInitiator && !now.Before(l.lastKeepalive.Add(ping)) {
				actions = append(actions, action{linkID: linkID, keepalive: true})
			}
			if !now.Before(anchor.Add(staleTime)) {
				l.stale = true
				l.staleSince = now
				logAt(t.logger, LogDebug, "link %x stale: nothing heard for %v (keepalive %v)",
					linkID[:4], now.Sub(anchor).Round(time.Second), keepalive)
			}
		}
		l.mu.Unlock()
	}
	t.linkManager.mu.Unlock()

	for _, a := range actions {
		if a.close {
			logAt(t.logger, LogInfo, "link watchdog: closing %s link %x", a.why, a.linkID[:4])
			// SPEC §6.7.2: the watchdog emits a teardown packet AND
			// sets teardown_reason = TIMEOUT, so the peer does not sit
			// through its own timeout to reach the conclusion we just
			// did, and our own consumer can tell "went dark" from
			// "cleanly closed" — the one job §6.7.2 gives the reason.
			t.teardownLink(a.linkID, TeardownTimeout)
			continue
		}
		if a.keepalive {
			pkt, err := BuildLinkKeepalive(a.linkID)
			if err != nil {
				logAt(t.logger, LogError, "link sweep: build keepalive: %v", err)
				continue
			}
			// KEEPALIVE stays HEADER_1 even for a multi-hop peer: link
			// packets are routed by the relay link_table and forwarded
			// verbatim. Setting a transport_id (HEADER_2) makes the
			// destination's packet filter drop the keepalive as "for
			// another transport instance" (SPEC §6.4.3) — so the link
			// would silently go stale on any multi-hop path.
			//
			// Broadcast records last_outbound and last_keepalive
			// (noteLinkOutbound). It deliberately does NOT touch the
			// inbound clocks: our own ping is no evidence the peer is
			// alive, and refreshing on it is what used to keep links to
			// dead peers open forever.
			if err := t.Broadcast(pkt); err != nil {
				logAt(t.logger, LogWarn, "link sweep: broadcast keepalive: %v", err)
			}
		}
	}
}

// AnnouncePeriodically re-broadcasts the announce returned by build() on
// every tick. Returns when ctx is cancelled.
//
// On startup it also issues a "burst": announces at t=0, t=5s, and
// t=30s so any peer that connects to the same transport node within
// the first half-minute receives our announce promptly. Without this
// burst, a leaf peer that joins right after fwdsvc starts has to wait
// until fwdsvc's NEXT periodic tick (up to interval) before it sees a
// fresh announce — which on multi-hop paths typically translates to
// 30+ s of LRREQ-times-out-and-retries before path discovery converges.
func (t *Transport) AnnouncePeriodically(ctx context.Context, interval time.Duration, build func() (*Packet, error)) {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	emit := func() {
		p, err := build()
		if err != nil {
			logAt(t.logger, LogError, "announce build: %v", err)
			return
		}
		if err := t.Broadcast(p); err != nil {
			logAt(t.logger, LogWarn, "announce broadcast: %v", err)
		}
	}
	// Startup burst: 0s, 5s, 30s. Keeps fresh-connect peers from
	// waiting up to a full `interval` for path discovery to converge.
	emit()
	go func() {
		select {
		case <-time.After(5 * time.Second):
			emit()
		case <-ctx.Done():
			return
		}
		select {
		case <-time.After(25 * time.Second):
			emit()
		case <-ctx.Done():
			return
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			emit()
		}
	}
}

// PinDestinations replaces the set of destinations protected from
// cache eviction. Peers in this set are only evicted when there is
// nothing unpinned left to evict.
//
// Callers pass the destinations they depend on being able to VERIFY —
// for the forwarding service that is the roster, since a member whose
// key we have lost cannot be authenticated and their messages are
// dropped. Membership is the natural lifetime: a peer stays pinned for
// as long as it is passed in, and is released as soon as it is not
// (leave, kick, prune). Callers re-assert the full set rather than
// mutating it incrementally, so a missed removal cannot leak a pin.
//
// Passing nil unpins everything.
func (t *Transport) PinDestinations(destHashes [][]byte) {
	pinned := make(map[string]struct{}, len(destHashes))
	for _, h := range destHashes {
		if len(h) == IdentityHashLen {
			pinned[hex.EncodeToString(h)] = struct{}{}
		}
	}
	t.mu.Lock()
	t.pinned = pinned
	t.mu.Unlock()
}

// PinnedCount reports how many destinations are currently pinned.
func (t *Transport) PinnedCount() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.pinned)
}

// noteHeardLocked records that dest announced at now, for the announce
// log. When the record is full and dest is not already in it, one
// arbitrary entry is dropped first. That is O(1), unlike an oldest-first
// scan, and the accuracy is enough for a log label. Callers must hold
// t.mu for writing.
func (t *Transport) noteHeardLocked(dest [IdentityHashLen]byte, now time.Time) {
	if _, ok := t.heard[dest]; !ok && len(t.heard) >= AnnounceLogMemory {
		for victim := range t.heard {
			delete(t.heard, victim)
			break
		}
	}
	t.heard[dest] = now.Unix()
}

// oldestEvictableLocked returns the map key of the entry to evict:
// the oldest unpinned entry, or — when every entry is pinned — the
// oldest entry overall, so the cache can never become unable to admit
// a new peer. Callers must hold t.mu for writing.
func (t *Transport) oldestEvictableLocked() string {
	var (
		oldestUnpinned string
		unpinnedAt     time.Time
		oldestAny      string
		anyAt          time.Time
	)
	for k, v := range t.known {
		if oldestAny == "" || v.LastSeen.Before(anyAt) {
			oldestAny, anyAt = k, v.LastSeen
		}
		if _, isPinned := t.pinned[k]; isPinned {
			continue
		}
		if oldestUnpinned == "" || v.LastSeen.Before(unpinnedAt) {
			oldestUnpinned, unpinnedAt = k, v.LastSeen
		}
	}
	if oldestUnpinned != "" {
		return oldestUnpinned
	}
	return oldestAny
}

// AcquireLink returns an ACTIVE link to `responderDestHash`, reusing an
// existing one or running the §6 handshake if none is live. Callers that
// need several round trips against the same peer — the §11 RPC paths,
// LXMF propagation retrieval — hold the link across them rather than
// paying a handshake per request.
func (t *Transport) AcquireLink(responderDestHash []byte, timeout time.Duration) (*Link, error) {
	if len(responderDestHash) != IdentityHashLen {
		return nil, fmt.Errorf("responder dest_hash must be %d bytes, got %d", IdentityHashLen, len(responderDestHash))
	}
	if timeout <= 0 {
		timeout = DefaultLinkSendTimeout
	}
	return t.acquireLinkTo(responderDestHash, time.Now().Add(timeout))
}

// IdentifyOnLink sends the §6.7.6 LINKIDENTIFY that tells the responder
// which long-term identity is driving this link. Required before any
// request the peer gates on identity — an LXMF propagation node answers
// ERROR_NO_IDENTITY (0xf0) to an unidentified /get.
func (t *Transport) IdentifyOnLink(linkID []byte, id *Identity) error {
	if id == nil {
		return errors.New("nil identity")
	}
	l := t.linkManager.Get(linkID)
	if l == nil {
		return fmt.Errorf("IdentifyOnLink: unknown link_id %x", linkID)
	}
	return t.sendLinkIdentify(linkID, l, id)
}
