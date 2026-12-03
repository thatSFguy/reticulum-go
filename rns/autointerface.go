package rns

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
	"sync"
	"time"
)

// AutoInterface — IPv6 link-local multicast peer discovery, SPEC §8.6,
// mirroring upstream RNS/Interfaces/AutoInterface.py.
//
// The discovery wire format is normative (SPEC §8.6.4): the body of every
// discovery datagram is exactly the 32-byte token
// SHA-256(group_id || link_local_address_text), and an upstream peer
// accepts nothing else. The multicast group (§8.6.1), ports (§8.6.2) and
// cadences (§8.6.3) are pinned by tests against values computed with
// upstream itself (reticulum-specifications tools/verify_auto_interface.py).
//
// Shape of the protocol: each node multicasts its token to a group
// address derived from a shared group id every ANNOUNCE_INTERVAL, and
// unicasts the same token to every peer it already knows on the unicast
// discovery port every reverse-peering interval (§8.6.2 "reverse
// peering"), so peering still completes where multicast only reaches one
// way. A node that receives a token matching the datagram's source
// address learns that peer and exchanges Reticulum packets with it as
// raw unicast UDP datagrams on the data port (§8.6.5).
//
// Every address involved is IPv6 link-local, so every send needs a zone
// (the interface name): without one Linux refuses the sendto with
// EINVAL. The zone is local to us and is never part of what is hashed.
const (
	// DefaultDiscoveryPort is the UDP port multicast discovery tokens go
	// to (SPEC §8.6.2). Reverse peering uses DefaultDiscoveryPort+1.
	DefaultDiscoveryPort = 29716
	// DefaultDataPort carries the actual Reticulum packets (SPEC §8.6.2).
	DefaultDataPort = 42671
	// DefaultGroupID is upstream's default; peers must share it to find
	// each other, and a different one partitions the mesh cleanly.
	DefaultGroupID = "reticulum"

	// AutoInterfaceHWMTU is upstream's AutoInterface.HW_MTU (SPEC §8.6.5).
	AutoInterfaceHWMTU = 1196

	// PeeringTimeout drops a peer that has not been heard from within
	// this window (upstream PEERING_TIMEOUT, SPEC §8.6.3).
	PeeringTimeout = 22 * time.Second

	// AutoAnnounceInterval is the multicast discovery cadence (upstream
	// ANNOUNCE_INTERVAL, SPEC §8.6.3).
	AutoAnnounceInterval = 1600 * time.Millisecond

	// ReversePeeringInterval is the cadence of the unicast token to each
	// known peer: ANNOUNCE_INTERVAL × 3.25 = 5.2s (SPEC §8.6.3).
	ReversePeeringInterval = AutoAnnounceInterval * 13 / 4

	// AutoPeerJobInterval is how often peers are aged out and reverse
	// peering is sent (upstream PEER_JOB_INTERVAL, SPEC §8.6.3).
	AutoPeerJobInterval = 4 * time.Second

	// MulticastEchoTimeout: if none of our own tokens has come back
	// within this window, multicast on the link is not working
	// (upstream MCAST_ECHO_TIMEOUT, SPEC §8.6.3).
	MulticastEchoTimeout = 6500 * time.Millisecond

	// AutoInitialPeeringWait is how long after start discovery datagrams
	// are ignored: ANNOUNCE_INTERVAL × 1.2 = 1.92s (SPEC §8.6.4).
	AutoInitialPeeringWait = AutoAnnounceInterval * 6 / 5

	// MulticastTemporaryAddressType / MulticastPermanentAddressType are
	// the flags nibble of the multicast address.
	MulticastTemporaryAddressType = "1"
	MulticastPermanentAddressType = "0"

	// MulticastScopeLink is the scope nibble for link-local.
	MulticastScopeLink = "2"

	// discoveryTokenLen is HASHLENGTH//8: the receiver compares only this
	// many leading bytes and ignores the rest (SPEC §8.6.4).
	discoveryTokenLen = sha256.Size
)

// AutoInterfaceGroupHash is SHA-256 of the group id — the seed for both
// the multicast address and the discovery token.
func AutoInterfaceGroupHash(groupID string) []byte {
	sum := sha256.Sum256([]byte(groupID))
	return sum[:]
}

// MulticastDiscoveryAddress derives the IPv6 multicast group from the
// group id, exactly as upstream does (SPEC §8.6.1, AutoInterface.py:202-212):
//
//	"ff" || address_type || scope || ":0" then six ":%02x" groups built
//	from group_hash bytes [2..14] as big-endian 16-bit pairs.
//
// Note the first group is the literal "0", not a hash-derived value —
// upstream computes one and then discards it (the line is commented out
// in the source). Deriving it instead produces an address on which no
// upstream peer is listening.
func MulticastDiscoveryAddress(groupID, addressType, scope string) string {
	g := AutoInterfaceGroupHash(groupID)
	addr := "ff" + addressType + scope + ":0"
	for i := 3; i <= 13; i += 2 {
		addr += fmt.Sprintf(":%02x", int(g[i])+(int(g[i-1])<<8))
	}
	return addr
}

// DiscoveryToken is what a peer sends to announce itself, on both the
// multicast and the reverse-peering path (SPEC §8.6.4):
// SHA-256(group_id || link_local_address_text).
//
// The address is hashed as its TEXT form, not its bytes, and without a
// %zone suffix. It doubles as proof the sender knows the group id and as
// a binding to the address they are announcing from, so a token replayed
// from a different address does not match what the receiver computes.
// Callers should pass the address through NormalizeLinkLocal first.
func DiscoveryToken(groupID, linkLocalAddress string) []byte {
	sum := sha256.Sum256([]byte(groupID + linkLocalAddress))
	return sum[:]
}

// embeddedScope matches the KAME-style scope some BSDs embed in the
// second hextet of a link-local address; upstream strips it
// (descope_linklocal, AutoInterface.py:80-85).
var embeddedScope = regexp.MustCompile(`^fe80:[0-9a-f]*::`)

// NormalizeLinkLocal turns a configured or OS-reported link-local address
// into the text form upstream hashes (SPEC §8.6.4): any %zone suffix
// dropped, any BSD embedded scope dropped, and the result in canonical
// RFC 5952 form — the same text a receiver gets from inet_ntop on the
// datagram's source address. It returns "" for text that is not an IPv6
// address.
func NormalizeLinkLocal(addr string) string {
	addr = strings.ToLower(strings.TrimSpace(addr))
	if i := strings.IndexByte(addr, '%'); i >= 0 {
		addr = addr[:i]
	}
	addr = embeddedScope.ReplaceAllString(addr, "fe80::")
	ip := net.ParseIP(addr)
	if ip == nil || ip.To4() != nil {
		return ""
	}
	return ip.String()
}

// autoPeer is one discovered neighbour.
type autoPeer struct {
	addr         string // zone-less canonical text, the token input
	zone         string // interface the peer was heard on
	lastSeen     time.Time
	lastOutbound time.Time // last reverse-peering token we sent it
}

// udpWriter is the outbound socket seam, so the send paths can be tested
// without a link-local network.
type udpWriter interface {
	WriteToUDP(b []byte, addr *net.UDPAddr) (int, error)
}

// AutoInterface discovers peers by IPv6 link-local multicast and
// exchanges Reticulum packets with them over unicast UDP.
type AutoInterface struct {
	groupID  string
	scope    string
	addrType string

	discoveryPort int
	dataPort      int

	inbox chan []byte
	done  chan struct{}

	log *rateLimitedLogger

	mu    sync.Mutex
	peers map[string]*autoPeer

	// ifname and localAddr are set by Start: the zone for every send and
	// our own normalised link-local address. A token from localAddr is
	// our own multicast echo (SPEC §8.6.4), not a peer.
	ifname    string
	localAddr string
	lastEcho  time.Time
	carrierOK bool

	outMu sync.Mutex
	out   udpWriter

	closed  bool
	timeout time.Duration
}

// NewAutoInterface builds an interface for a group. It does no I/O:
// binding sockets is the caller's job via Start, so the discovery and
// peer-table logic can be exercised without a multicast-capable network.
func NewAutoInterface(groupID string) *AutoInterface {
	if groupID == "" {
		groupID = DefaultGroupID
	}
	return &AutoInterface{
		groupID:       groupID,
		scope:         MulticastScopeLink,
		addrType:      MulticastTemporaryAddressType,
		discoveryPort: DefaultDiscoveryPort,
		dataPort:      DefaultDataPort,
		inbox:         make(chan []byte, 128),
		done:          make(chan struct{}),
		log:           newRateLimitedLogger(nil),
		peers:         map[string]*autoPeer{},
		timeout:       PeeringTimeout,
		carrierOK:     true,
	}
}

// SetLogger installs a logger for send failures and multicast-echo
// (carrier) changes. Call before Start. Lines driven by the network are
// rate limited.
func (a *AutoInterface) SetLogger(l Logger) {
	a.log = newRateLimitedLogger(l)
}

// MulticastAddress is the group this interface discovers on.
func (a *AutoInterface) MulticastAddress() string {
	return MulticastDiscoveryAddress(a.groupID, a.addrType, a.scope)
}

// unicastDiscoveryPort is discovery_port + 1, the reverse-peering port
// (SPEC §8.6.2).
func (a *AutoInterface) unicastDiscoveryPort() int { return a.discoveryPort + 1 }

// Token is the discovery token this interface announces from `addr`.
func (a *AutoInterface) Token(addr string) []byte {
	if n := NormalizeLinkLocal(addr); n != "" {
		addr = n
	}
	return DiscoveryToken(a.groupID, addr)
}

// HandleDiscovery processes an inbound discovery datagram from `addr`
// (SPEC §8.6.4), which may carry a %zone suffix; without one the peer is
// reached through the interface Start bound.
//
// The token must match what we compute for THAT address: it is the only
// thing separating a peer of ours from any other UDP sender that can
// reach the group, and binding it to the source address stops a token
// observed on the wire being replayed from somewhere else. Only the first
// 32 bytes are compared; upstream ignores anything after them. A token
// from our own address is a multicast echo: it is recorded for carrier
// detection and reported as not-a-peer.
func (a *AutoInterface) HandleDiscovery(token []byte, addr string, now time.Time) bool {
	zone := ""
	if i := strings.IndexByte(addr, '%'); i >= 0 {
		zone = addr[i+1:]
	}
	return a.handleDiscovery(token, addr, zone, now)
}

func (a *AutoInterface) handleDiscovery(token []byte, addr, zone string, now time.Time) bool {
	addr = NormalizeLinkLocal(addr)
	if addr == "" || len(token) < discoveryTokenLen {
		return false
	}
	want := DiscoveryToken(a.groupID, addr)
	if subtle.ConstantTimeCompare(want, token[:discoveryTokenLen]) != 1 {
		return false
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.localAddr != "" && addr == a.localAddr {
		a.lastEcho = now
		return false
	}
	if zone == "" {
		zone = a.ifname
	}
	a.expireLocked(now)
	if p, ok := a.peers[addr]; ok {
		p.lastSeen = now
		if p.zone == "" {
			p.zone = zone
		}
		return true
	}
	// lastOutbound starts at now, as upstream's does (add_peer): the
	// first reverse-peering token goes out one interval after discovery.
	a.peers[addr] = &autoPeer{addr: addr, zone: zone, lastSeen: now, lastOutbound: now}
	return true
}

func (a *AutoInterface) expireLocked(now time.Time) {
	for k, p := range a.peers {
		if now.Sub(p.lastSeen) > a.timeout {
			delete(a.peers, k)
		}
	}
}

// Peers returns the currently-live peer addresses (zone-less).
func (a *AutoInterface) Peers(now time.Time) []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.expireLocked(now)
	out := make([]string, 0, len(a.peers))
	for addr := range a.peers {
		out = append(out, addr)
	}
	return out
}

// peerUDPAddr is where a peer is reached on `port`: its link-local
// address with the interface as zone. A zone-less link-local
// destination is rejected by the kernel (EINVAL).
func peerUDPAddr(p *autoPeer, port int) *net.UDPAddr {
	return &net.UDPAddr{IP: net.ParseIP(p.addr), Port: port, Zone: p.zone}
}

// groupUDPAddrLocked is the multicast discovery destination, zoned to
// the interface: ff12:: is link-scope, so like a unicast link-local
// address it needs one, and the zone is also what picks the outgoing
// interface.
func (a *AutoInterface) groupUDPAddrLocked() *net.UDPAddr {
	return &net.UDPAddr{IP: net.ParseIP(a.MulticastAddress()), Port: a.discoveryPort, Zone: a.ifname}
}

// Send delivers a packet to every live peer over unicast UDP
// (SPEC §8.6.5: one packet per datagram, no framing).
//
// Upstream spawns one interface per peer and lets the Transport
// broadcast; presenting one Interface and fanning out here is the same
// choice TCPServer makes, and for the same reason — the peer set is
// simpler to manage in one place than spread across Transport state.
func (a *AutoInterface) Send(packet []byte) error {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return fmt.Errorf("auto interface closed")
	}
	a.expireLocked(time.Now())
	targets := make([]*net.UDPAddr, 0, len(a.peers))
	for _, p := range a.peers {
		targets = append(targets, peerUDPAddr(p, a.dataPort))
	}
	a.mu.Unlock()

	var failed int
	var firstErr error
	for _, dst := range targets {
		if err := a.writeTo(packet, dst); err != nil {
			failed++
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	if failed > 0 {
		return fmt.Errorf("auto interface: %d of %d peers failed: %w", failed, len(targets), firstErr)
	}
	return nil
}

// writeTo sends one datagram on the shared outbound socket, opening it
// on first use as upstream does (outbound_udp_socket).
func (a *AutoInterface) writeTo(b []byte, dst *net.UDPAddr) error {
	a.outMu.Lock()
	defer a.outMu.Unlock()
	if a.out == nil {
		conn, err := net.ListenUDP("udp6", &net.UDPAddr{})
		if err != nil {
			return err
		}
		a.out = conn
	}
	_, err := a.out.WriteToUDP(b, dst)
	return err
}

// announce multicasts our token to the group (SPEC §8.6.4).
func (a *AutoInterface) announce() error {
	a.mu.Lock()
	token := DiscoveryToken(a.groupID, a.localAddr)
	group := a.groupUDPAddrLocked()
	a.mu.Unlock()
	return a.writeTo(token, group)
}

// peerJob is one PEER_JOB_INTERVAL pass (upstream peer_jobs): age out
// peers, send the reverse-peering token to every peer not sent one
// within ReversePeeringInterval (SPEC §8.6.2), and track whether our
// own multicast is echoing back (SPEC §8.6.3).
func (a *AutoInterface) peerJob(now time.Time) {
	a.mu.Lock()
	a.expireLocked(now)
	token := DiscoveryToken(a.groupID, a.localAddr)
	var due []*net.UDPAddr
	for _, p := range a.peers {
		if now.Sub(p.lastOutbound) > ReversePeeringInterval {
			p.lastOutbound = now
			due = append(due, peerUDPAddr(p, a.unicastDiscoveryPort()))
		}
	}
	ifname := a.ifname
	changed, echoOK := false, true
	if ifname != "" {
		echoOK = now.Sub(a.lastEcho) <= MulticastEchoTimeout
		changed = echoOK != a.carrierOK
		a.carrierOK = echoOK
	}
	a.mu.Unlock()

	for _, dst := range due {
		if err := a.writeTo(token, dst); err != nil {
			a.log.Limited(LogWarn, "autointerface-reverse", "auto interface: reverse peering to %s failed: %v", dst, err)
		}
	}
	if changed {
		if echoOK {
			logAt(a.log.inner, LogWarn, "auto interface: multicast echo recovered on %s", ifname)
		} else {
			logAt(a.log.inner, LogWarn, "auto interface: no multicast echo on %s within %v; multicast may be blocked or the carrier lost", ifname, MulticastEchoTimeout)
		}
	}
}

// Deliver injects an inbound packet, for the data-socket reader.
func (a *AutoInterface) Deliver(packet []byte) {
	select {
	case a.inbox <- append([]byte(nil), packet...):
	case <-a.done:
	default:
		// Bounded like every other inbound path: a full inbox drops
		// rather than blocking whatever is pumping the socket.
	}
}

// deliverFrom accepts a data datagram only from a live known peer,
// refreshing it, as upstream does (process_incoming: addr in
// spawned_interfaces; AutoInterfacePeer.process_incoming → refresh_peer).
// Anything else on the data port is from a host that never proved group
// membership.
func (a *AutoInterface) deliverFrom(packet []byte, addr string, now time.Time) bool {
	addr = NormalizeLinkLocal(addr)
	a.mu.Lock()
	p, ok := a.peers[addr]
	if ok && now.Sub(p.lastSeen) <= a.timeout {
		p.lastSeen = now
	} else {
		ok = false
	}
	a.mu.Unlock()
	if ok {
		a.Deliver(packet)
	}
	return ok
}

// Inbox returns inbound packets.
func (a *AutoInterface) Inbox() <-chan []byte { return a.inbox }

// Done is closed when the interface stops.
func (a *AutoInterface) Done() <-chan struct{} { return a.done }

// Close stops the interface. Idempotent.
func (a *AutoInterface) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return nil
	}
	a.closed = true
	close(a.done)
	return nil
}

// PeerKey is the map key a peer address is tracked under, exposed for
// tests and diagnostics.
func PeerKey(addr string) string { return hex.EncodeToString([]byte(addr)) }

// linkLocalOf returns the first IPv6 link-local address on iface.
func linkLocalOf(iface *net.Interface) (string, error) {
	addrs, err := iface.Addrs()
	if err != nil {
		return "", err
	}
	for _, ad := range addrs {
		if ipn, ok := ad.(*net.IPNet); ok && ipn.IP.To4() == nil && ipn.IP.IsLinkLocalUnicast() {
			return ipn.IP.String(), nil
		}
	}
	return "", errors.New("no IPv6 link-local address")
}

// Start binds the discovery, reverse-peering and data sockets on
// `ifaceName` and begins announcing.
//
// linkLocalAddr is our address on that interface, as it is hashed into
// the token; "" picks the interface's first fe80:: address, and a %zone
// suffix is accepted and dropped. announceEvery <= 0 means upstream's
// ANNOUNCE_INTERVAL (1.6s); a much slower cadence risks peer flap with
// upstream (SPEC §8.6.3).
//
// This is the part that needs a real network: an IPv6 link-local
// multicast join on a specific interface. Everything above it —
// derivations, token verification, the peer table, fan-out — works
// without one and is tested.
func (a *AutoInterface) Start(ifaceName, linkLocalAddr string, announceEvery time.Duration) error {
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return fmt.Errorf("interface %s: %w", ifaceName, err)
	}
	if linkLocalAddr == "" {
		if linkLocalAddr, err = linkLocalOf(iface); err != nil {
			return fmt.Errorf("interface %s: %w", ifaceName, err)
		}
	}
	local := NormalizeLinkLocal(linkLocalAddr)
	if local == "" {
		return fmt.Errorf("link-local address %q is not an IPv6 address", linkLocalAddr)
	}
	start := time.Now()
	a.mu.Lock()
	a.ifname = ifaceName
	a.localAddr = local
	// Like upstream (multicast_echoes[ifname] = time.time() at adoption),
	// the echo clock starts at Start so the first job does not report a
	// lost carrier before the first announce has had time to loop back.
	a.lastEcho = start
	group := a.groupUDPAddrLocked()
	a.mu.Unlock()

	if group.IP == nil {
		return fmt.Errorf("derived multicast address %q is not parseable", a.MulticastAddress())
	}
	disc, err := net.ListenMulticastUDP("udp6", iface, group)
	if err != nil {
		return fmt.Errorf("join %s on %s: %w", group.IP, ifaceName, err)
	}
	// Reverse peering and data are bound to our link-local address on
	// this interface, as upstream binds them, so a node on another
	// interface of the same host can hold the same ports.
	localIP := net.ParseIP(local)
	udisc, err := net.ListenUDP("udp6", &net.UDPAddr{IP: localIP, Port: a.unicastDiscoveryPort(), Zone: ifaceName})
	if err != nil {
		disc.Close()
		return fmt.Errorf("bind unicast discovery port %d: %w", a.unicastDiscoveryPort(), err)
	}
	data, err := net.ListenUDP("udp6", &net.UDPAddr{IP: localIP, Port: a.dataPort, Zone: ifaceName})
	if err != nil {
		disc.Close()
		udisc.Close()
		return fmt.Errorf("bind data port %d: %w", a.dataPort, err)
	}

	acceptAfter := start.Add(AutoInitialPeeringWait)
	go a.discoveryLoop(disc, ifaceName, acceptAfter)
	go a.discoveryLoop(udisc, ifaceName, acceptAfter)
	go a.dataLoop(data)
	go a.announceLoop(ifaceName, announceEvery)
	go a.peerJobLoop()

	go func() {
		<-a.done
		disc.Close()
		udisc.Close()
		data.Close()
		a.outMu.Lock()
		if c, ok := a.out.(*net.UDPConn); ok {
			c.Close()
		}
		a.outMu.Unlock()
	}()
	return nil
}

// discoveryLoop reads tokens from the multicast or the reverse-peering
// socket; both are authenticated the same way (SPEC §8.6.2).
func (a *AutoInterface) discoveryLoop(conn *net.UDPConn, ifname string, acceptAfter time.Time) {
	buf := make([]byte, 1024)
	for {
		n, src, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		now := time.Now()
		if now.Before(acceptAfter) {
			continue // SPEC §8.6.4 initial peering wait
		}
		// The token binds to the zone-less source text; the zone is ours.
		// A mismatch is a different group or a replay from the wrong
		// address — silent, since the group is shared with anyone who
		// can reach it.
		a.handleDiscovery(buf[:n], src.IP.String(), ifname, now)
	}
}

func (a *AutoInterface) dataLoop(conn *net.UDPConn) {
	buf := make([]byte, 2048)
	for {
		n, src, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if n < header1MinLen {
			continue
		}
		a.deliverFrom(buf[:n], src.IP.String(), time.Now())
	}
}

func (a *AutoInterface) announceLoop(ifname string, every time.Duration) {
	if every <= 0 {
		every = AutoAnnounceInterval
	}
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		if err := a.announce(); err != nil {
			a.log.Limited(LogWarn, "autointerface-announce", "auto interface: multicast announce on %s failed: %v", ifname, err)
		}
		select {
		case <-ticker.C:
		case <-a.done:
			return
		}
	}
}

func (a *AutoInterface) peerJobLoop() {
	ticker := time.NewTicker(AutoPeerJobInterval)
	defer ticker.Stop()
	for {
		select {
		case now := <-ticker.C:
			a.peerJob(now)
		case <-a.done:
			return
		}
	}
}
