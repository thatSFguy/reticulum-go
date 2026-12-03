package rns

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
)

// Announce stamps (SPEC §4.7, RNS ≥ 1.6).
//
// Since RNS 1.6 every announce ends in an 18-byte extension payload,
// appended to app_data before signing so the §4.2 signature covers it:
//
//	app_data on the wire = [application app_data] || 0xC1 || ext_flags(1) || stamp(14) || lr_cost_frac(1) || lr_cost_int(1)
//
// The stamp is proof-of-work over the 90-byte material
// dest_hash || public_key(64) || name_hash(10), with NO workblock
// expansion. Since RNS 1.6.2 enforcement is the default and cannot be
// turned off from upstream's config: an RNS 1.6.2 node — leaf or relay —
// silently drops an announce without a stamp worth DestinationCost, and
// does not forward it. So every announce we emit is stamped, and like
// upstream we drop unstamped announces on receipt (see
// Transport.SetAnnounceStampEnforcement).
const (
	// AnnounceExtLen is Identity.EXTPAYLOADLENGTH: marker, flags, stamp
	// and the two lr_cost bytes.
	AnnounceExtLen = 2 + AnnounceStampLen + 2
	// AnnounceStampLen is Identity.STAMPLENGTH.
	AnnounceStampLen = 14
	// announceExtMarker is Identity.EXTPAYLOADMARKER, the one byte
	// msgpack never emits at an object boundary.
	announceExtMarker = 0xC1
	// announceExtFlags is Destination.get_ext_flags(): no bits defined.
	announceExtFlags = 0x00

	// DestinationCost is Transport.DESTINATION_COST: the stamp value an
	// RNS 1.6 receiver requires on an inbound announce by default.
	DestinationCost = 23.5
	// DestinationValue is Transport.DESTINATION_VALUE: the value
	// upstream generates its own announce stamps to. Grinding past
	// DestinationCost leaves headroom for a receiving interface
	// configured with a higher destination_cost.
	DestinationValue = 25.0
	// LRCost is Transport.LR_COST: the link-request cost a destination
	// requires (and announces) when none is set for it (SPEC §6.1.1).
	LRCost = 12.5
	// LinkCostCap is Transport.LINK_COST_CAP, the most a destination can
	// require of inbound link requests.
	LinkCostCap = 40
)

// announceStampValue is what we grind our own announce stamps to, and
// announceStampRequired what a stored stamp, and by default an inbound
// announce, must clear. Vars only so tests can make stamping cheap; see
// SetAnnounceStampDifficultyForTesting.
var (
	announceStampValue    = DestinationValue
	announceStampRequired = DestinationCost
)

// SetAnnounceStampDifficultyForTesting lowers the announce stamp value we
// generate and the value we require of inbound announces, process-wide,
// and returns a function restoring the previous values. Generating a
// real stamp takes seconds per destination, which a test suite minting
// fresh identities cannot afford. It is for tests only: announces
// stamped below DestinationCost are dropped by every RNS 1.6.2 node.
func SetAnnounceStampDifficultyForTesting(value, required float64) (restore func()) {
	ds := &destinationStamps
	ds.mu.Lock()
	pv, pr := announceStampValue, announceStampRequired
	announceStampValue, announceStampRequired = value, required
	ds.cache = map[string][]byte{}
	ds.mu.Unlock()
	return func() {
		ds.mu.Lock()
		announceStampValue, announceStampRequired = pv, pr
		ds.cache = map[string][]byte{}
		ds.mu.Unlock()
	}
}

// linkCostBits holds the link-request cost a destination with none set
// asks and announces: LRCost, except under SetDefaultLinkCostForTesting.
// Atomic because links still in flight from one test read it while the
// next swaps it.
var linkCostBits atomic.Uint64

func init() { linkCostBits.Store(math.Float64bits(LRCost)) }

func defaultLinkCost() float64 { return math.Float64frombits(linkCostBits.Load()) }

// SetDefaultLinkCostForTesting replaces LRCost as the link-request cost a
// destination without LocalDestination.LinkCost requires and announces,
// and that an initiator grinds for a peer that announced none, then
// returns a function that restores it. For tests only. A 12.5-bit grind
// is 15 s of X25519 keygen under -race on a loaded runner, which is
// LINK_STAMP_TIMEOUT, so every link test flakes without it. Call it from
// TestMain beside SetAnnounceStampDifficultyForTesting.
func SetDefaultLinkCostForTesting(cost float64) (restore func()) {
	prev := linkCostBits.Swap(math.Float64bits(cost))
	return func() { linkCostBits.Store(prev) }
}

// AnnounceStampMaterial is the §4.7 stamp material for a destination:
// dest_hash || public_key(64) || name_hash(10). Used directly as the
// workblock.
func AnnounceStampMaterial(destHash, publicKey, nameHash []byte) []byte {
	m := make([]byte, 0, len(destHash)+len(publicKey)+len(nameHash))
	m = append(m, destHash...)
	m = append(m, publicKey...)
	m = append(m, nameHash...)
	return m
}

// encodeLinkCostBytes renders a link cost as the trailer's last two
// bytes. Upstream writes cost_to_bytes(cost) = (int, frac) reversed, so
// the FRACTION byte comes first: 12.5 is 80 0c, 3.25 is 40 03.
func encodeLinkCostBytes(cost float64) [2]byte {
	fp := StampCostToFP(cost)
	return [2]byte{byte(fp & 0xFF), byte((fp >> stampCostFPBits) & 0xFF)}
}

// AnnounceExtPayload builds the 18-byte §4.7 trailer for a stamp and
// announced link cost.
func AnnounceExtPayload(stamp []byte, linkCost float64) ([]byte, error) {
	if len(stamp) != AnnounceStampLen {
		return nil, fmt.Errorf("announce stamp must be %d bytes, got %d", AnnounceStampLen, len(stamp))
	}
	cb := encodeLinkCostBytes(linkCost)
	out := make([]byte, 0, AnnounceExtLen)
	out = append(out, announceExtMarker, announceExtFlags)
	out = append(out, stamp...)
	out = append(out, cb[0], cb[1])
	return out, nil
}

// AnnounceStampStatus is the outcome of checking an announce's §4.7
// trailer, mirroring the states upstream's validate_announce signals.
type AnnounceStampStatus int

const (
	// AnnounceStampNone: no recognisable trailer (too short, wrong
	// marker, reserved bit set, or lr_cost over the cap). Upstream's
	// "no_stamp".
	AnnounceStampNone AnnounceStampStatus = iota
	// AnnounceStampInsufficient: a trailer whose stamp misses the
	// required value. Upstream's "invalid_stamp".
	AnnounceStampInsufficient
	// AnnounceStampValid: the stamp clears the required value; the
	// trailer has been stripped from AppData.
	AnnounceStampValid
)

func (s AnnounceStampStatus) String() string {
	switch s {
	case AnnounceStampValid:
		return "valid"
	case AnnounceStampInsufficient:
		return "invalid_stamp"
	default:
		return "no_stamp"
	}
}

// CheckStamp applies the §4.7 receive rule (RNS/Identity.py
// validate_announce) against requiredValue:
//
//  1. Without at least AnnounceExtLen bytes of app_data, a 0xC1 marker,
//     a clear bit 7 in the last byte and an lr_cost ≤ StampCostCap, the
//     announce is unstamped.
//  2. Otherwise the 14-byte stamp is validated over the non-expanded
//     material at requiredValue.
//  3. If valid, the trailer is cut off AppData (an empty remainder
//     becomes nil) and Stamp, StampValue and LinkCost are recorded.
//
// If it is not valid, AppData is left verbatim, as RNS 1.6.1 does with
// enforcement off. The signature always covers the trailer; Verify keeps
// checking the bytes as received whether or not CheckStamp ran first.
func (a *Announce) CheckStamp(requiredValue float64) AnnounceStampStatus {
	ad := a.signedData()
	if len(ad) < AnnounceExtLen {
		return AnnounceStampNone
	}
	ext := ad[len(ad)-AnnounceExtLen:]
	anchor := ext[AnnounceExtLen-1]
	lrFP := int(anchor&0x7F)<<stampCostFPBits | int(ext[AnnounceExtLen-2])
	if ext[0] != announceExtMarker || anchor&0x80 != 0 || lrFP > StampCostCap*stampCostFP {
		return AnnounceStampNone
	}
	stamp := ext[2 : 2+AnnounceStampLen]
	material := AnnounceStampMaterial(a.DestHash, a.PublicKey, a.NameHash)
	a.StampValue = StampValue(material, stamp)
	if !StampValid(material, stamp, requiredValue) {
		return AnnounceStampInsufficient
	}
	a.rawAppData = ad
	a.Stamp = append([]byte(nil), stamp...)
	lr := StampCostFromFP(lrFP)
	a.LinkCost = &lr
	a.AppData = ad[:len(ad)-AnnounceExtLen]
	if len(a.AppData) == 0 {
		a.AppData = nil
	}
	return AnnounceStampValid
}

// signedData returns app_data exactly as it was signed.
func (a *Announce) signedData() []byte {
	if a.rawAppData != nil {
		return a.rawAppData
	}
	return a.AppData
}

// DestinationStampStore persists announce stamps. Upstream computes a
// destination's stamp once and keeps it under {storagepath}/stamps/,
// because at DestinationValue it is ~2^25 hashes and the material never
// changes. A library has no storage path of its own, so applications
// that restart should install one with SetDestinationStampStore;
// without one, stamps are kept in memory for the life of the process.
type DestinationStampStore interface {
	// LoadDestinationStamp returns the stored stamp for destHash, if any.
	// A stored stamp that no longer validates is ignored and regenerated.
	LoadDestinationStamp(destHash []byte) ([]byte, bool)
	// StoreDestinationStamp saves a newly generated stamp.
	StoreDestinationStamp(destHash, stamp []byte) error
}

// FileDestinationStampStore keeps one <dest_hash hex>.dstamp file per
// destination in Dir, holding the raw 14-byte stamp.
type FileDestinationStampStore struct{ Dir string }

func (s FileDestinationStampStore) path(destHash []byte) string {
	return filepath.Join(s.Dir, hex.EncodeToString(destHash)+".dstamp")
}

// LoadDestinationStamp implements DestinationStampStore.
func (s FileDestinationStampStore) LoadDestinationStamp(destHash []byte) ([]byte, bool) {
	b, err := os.ReadFile(s.path(destHash))
	if err != nil || len(b) != AnnounceStampLen {
		return nil, false
	}
	return b, true
}

// StoreDestinationStamp implements DestinationStampStore.
func (s FileDestinationStampStore) StoreDestinationStamp(destHash, stamp []byte) error {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	tmp := s.path(destHash) + ".tmp"
	if err := os.WriteFile(tmp, stamp, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path(destHash))
}

// destinationStamps caches stamps per destination and makes concurrent
// requests for the same destination share one search.
var destinationStamps = struct {
	mu       sync.Mutex
	store    DestinationStampStore
	cache    map[string][]byte
	inflight map[string]*stampJob

	// ctx bounds every background grind; AbortDestinationStamps cancels
	// it and installs a fresh one. grinds counts the goroutines still
	// running, including their write to the store.
	ctx    context.Context
	cancel context.CancelFunc
	grinds sync.WaitGroup
}{cache: map[string][]byte{}, inflight: map[string]*stampJob{}}

func init() {
	destinationStamps.ctx, destinationStamps.cancel = context.WithCancel(context.Background())
}

type stampJob struct {
	done  chan struct{}
	stamp []byte
	err   error
}

// WaitDestinationStamps blocks until every destination-stamp grind
// running in the background — started by PrepareDestinationStamp, by
// DestinationStamp, or by building an announce — has finished, including
// its write to the DestinationStampStore, or until ctx is done.
//
// The grind outlives its caller on purpose (a stamp takes seconds and is
// worth keeping), and the store is process-wide. So a test that points
// the store at t.TempDir() must wait here, or call
// AbortDestinationStamps, before the directory is removed. Otherwise the
// late write races the cleanup and fails with "directory not empty".
func WaitDestinationStamps(ctx context.Context) error {
	done := make(chan struct{})
	go func() {
		destinationStamps.grinds.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// AbortDestinationStamps cancels every background destination-stamp
// grind and returns once they have all stopped. Nothing is written to the
// store after it returns. Callers still waiting in DestinationStamp get
// ErrNoDestinationStamp. Stamps already found stay cached, and later
// requests grind afresh. Meant for test cleanup and for shutting down; see
// WaitDestinationStamps.
func AbortDestinationStamps() {
	ds := &destinationStamps
	ds.mu.Lock()
	ds.cancel()
	ds.ctx, ds.cancel = context.WithCancel(context.Background())
	ds.mu.Unlock()
	ds.grinds.Wait()
}

// SetDestinationStampStore installs the store announce stamps are loaded
// from and saved to. Pass nil to go back to in-memory only.
func SetDestinationStampStore(s DestinationStampStore) {
	destinationStamps.mu.Lock()
	destinationStamps.store = s
	destinationStamps.mu.Unlock()
}

// ErrNoDestinationStamp is returned when an announce stamp could not be
// produced, e.g. because the search was cancelled.
var ErrNoDestinationStamp = errors.New("no destination stamp")

// DestinationStamp returns the §4.7 stamp for the destination fullName of
// id, generating it on first use at DestinationValue. Generation uses
// every CPU and takes seconds; call PrepareDestinationStamp early so the
// first announce doesn't wait. ctx bounds only this caller's wait: a
// search, once started, runs to completion so the next caller gets it.
func DestinationStamp(ctx context.Context, id *Identity, fullName string) ([]byte, error) {
	if id == nil {
		return nil, errors.New("nil identity")
	}
	nameHash := NameHash(fullName)
	destHash := DestinationHash(nameHash, id.Hash())
	material := AnnounceStampMaterial(destHash, id.PublicKey(), nameHash)
	key := hex.EncodeToString(destHash)

	ds := &destinationStamps
	ds.mu.Lock()
	if s, ok := ds.cache[key]; ok {
		ds.mu.Unlock()
		return s, nil
	}
	job, running := ds.inflight[key]
	if !running {
		store := ds.store
		if store != nil {
			if s, ok := store.LoadDestinationStamp(destHash); ok && StampValid(material, s, announceStampRequired) {
				ds.cache[key] = s
				ds.mu.Unlock()
				return s, nil
			}
		}
		job = &stampJob{done: make(chan struct{})}
		ds.inflight[key] = job
		value := announceStampValue
		grindCtx := ds.ctx
		ds.grinds.Add(1)
		go func() {
			defer ds.grinds.Done()
			s, err := GenerateStamp(grindCtx, material, AnnounceStampLen, value)
			ds.mu.Lock()
			delete(ds.inflight, key)
			if err == nil {
				ds.cache[key] = s
			}
			ds.mu.Unlock()
			if err == nil && store != nil {
				_ = store.StoreDestinationStamp(destHash, s)
			}
			job.stamp, job.err = s, err
			close(job.done)
		}()
	}
	ds.mu.Unlock()

	select {
	case <-job.done:
		if job.err != nil {
			return nil, fmt.Errorf("%w: %v", ErrNoDestinationStamp, job.err)
		}
		return job.stamp, nil
	case <-ctx.Done():
		return nil, fmt.Errorf("%w: %v", ErrNoDestinationStamp, ctx.Err())
	}
}

// PrepareDestinationStamp starts generating the announce stamp for
// fullName in the background, if it isn't already known, and returns at
// once.
func PrepareDestinationStamp(id *Identity, fullName string) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // don't wait; the search continues regardless
	_, _ = DestinationStamp(ctx, id, fullName)
}
