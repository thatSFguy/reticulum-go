package rns

import (
	"bytes"
	"encoding/hex"
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

// SPEC §8.6.1 / §8.6.4. These values were computed with upstream RNS
// 1.5.0 for the default group id and re-confirmed against RNS 1.6.2 by
// reticulum-specifications tools/verify_auto_interface.py, so they pin
// the derivation against the thing we have to interoperate with.
func TestAutoInterfaceDerivationsMatchUpstream(t *testing.T) {
	const wantGroupHash = "eac4d70bfb1c16e45e39485e31e1f5ccb18cedf878e0310d9a96100168f89f0d"
	if got := hex.EncodeToString(AutoInterfaceGroupHash(DefaultGroupID)); got != wantGroupHash {
		t.Errorf("group hash = %s, upstream = %s", got, wantGroupHash)
	}

	// ff12:0:... — the first group is the literal "0"; upstream computes
	// one from the hash and then discards it (the line is commented out
	// in its source). Deriving it instead puts us on an address no
	// upstream peer is listening to.
	const wantAddr = "ff12:0:d70b:fb1c:16e4:5e39:485e:31e1"
	got := MulticastDiscoveryAddress(DefaultGroupID, MulticastTemporaryAddressType, MulticastScopeLink)
	if got != wantAddr {
		t.Errorf("multicast address = %s, upstream = %s", got, wantAddr)
	}

	const wantToken = "97b25576749ea936b0d8a8536ffaf442d157cf47d460dcf13c48b7bd18b6c163"
	if got := hex.EncodeToString(DiscoveryToken(DefaultGroupID, "fe80::1")); got != wantToken {
		t.Errorf("discovery token = %s, upstream = %s", got, wantToken)
	}
}

// A different group id must land on a different address, which is what
// makes group separation a real partition rather than a label.
func TestAutoInterfaceGroupSeparation(t *testing.T) {
	a := MulticastDiscoveryAddress("reticulum", MulticastTemporaryAddressType, MulticastScopeLink)
	b := MulticastDiscoveryAddress("something-else", MulticastTemporaryAddressType, MulticastScopeLink)
	if a == b {
		t.Error("two group ids derived the same multicast address")
	}
	if DiscoveryToken("a", "fe80::1") == nil {
		t.Fatal("nil token")
	}
	if hex.EncodeToString(DiscoveryToken("a", "fe80::1")) == hex.EncodeToString(DiscoveryToken("b", "fe80::1")) {
		t.Error("two group ids produced the same discovery token")
	}
}

// The token binds the sender to the address it announced from. A token
// observed on the wire and replayed from elsewhere must not peer.
func TestDiscoveryTokenIsBoundToTheSourceAddress(t *testing.T) {
	a := NewAutoInterface(DefaultGroupID)
	now := time.Now()

	good := a.Token("fe80::abcd")
	if !a.HandleDiscovery(good, "fe80::abcd", now) {
		t.Fatal("a valid token from its own address was rejected")
	}
	if len(a.Peers(now)) != 1 {
		t.Fatalf("peer count = %d, want 1", len(a.Peers(now)))
	}

	// Same token, different source: this is the replay case.
	if a.HandleDiscovery(good, "fe80::9999", now) {
		t.Error("a token replayed from another address was accepted")
	}
	// Wrong group id entirely.
	if a.HandleDiscovery(DiscoveryToken("other-group", "fe80::1234"), "fe80::1234", now) {
		t.Error("a token from a different group was accepted")
	}
	if a.HandleDiscovery([]byte{0x01, 0x02}, "fe80::1234", now) {
		t.Error("a truncated token was accepted")
	}
	if len(a.Peers(now)) != 1 {
		t.Errorf("peer count = %d after the rejected attempts, want 1", len(a.Peers(now)))
	}
}

// Peers expire after PEERING_TIMEOUT, and a re-announce refreshes them.
func TestAutoInterfacePeerExpiry(t *testing.T) {
	a := NewAutoInterface(DefaultGroupID)
	now := time.Now()
	addr := "fe80::dead"

	if !a.HandleDiscovery(a.Token(addr), addr, now) {
		t.Fatal("discovery rejected")
	}
	if got := len(a.Peers(now.Add(PeeringTimeout - time.Second))); got != 1 {
		t.Errorf("peer count = %d inside the timeout, want 1", got)
	}
	if got := len(a.Peers(now.Add(PeeringTimeout + time.Second))); got != 0 {
		t.Errorf("peer count = %d past the timeout, want 0", got)
	}

	// A re-announce brings it back and refreshes the clock.
	later := now.Add(PeeringTimeout * 2)
	if !a.HandleDiscovery(a.Token(addr), addr, later) {
		t.Fatal("re-announce rejected")
	}
	if got := len(a.Peers(later.Add(time.Second))); got != 1 {
		t.Errorf("peer count = %d after re-announce, want 1", got)
	}
}

// A repeated announce from a live peer must refresh rather than
// duplicate.
func TestAutoInterfaceDeduplicatesPeers(t *testing.T) {
	a := NewAutoInterface(DefaultGroupID)
	now := time.Now()
	addr := "fe80::beef"
	for i := 0; i < 5; i++ {
		if !a.HandleDiscovery(a.Token(addr), addr, now.Add(time.Duration(i)*time.Second)) {
			t.Fatal("discovery rejected")
		}
	}
	if got := len(a.Peers(now.Add(5 * time.Second))); got != 1 {
		t.Errorf("peer count = %d after five announces from one peer, want 1", got)
	}
}

func TestAutoInterfaceInboxAndClose(t *testing.T) {
	a := NewAutoInterface(DefaultGroupID)
	a.Deliver([]byte("packet"))
	select {
	case got := <-a.Inbox():
		if string(got) != "packet" {
			t.Errorf("inbox delivered %q", got)
		}
	case <-time.After(time.Second):
		t.Fatal("nothing arrived on the inbox")
	}

	if err := a.Close(); err != nil {
		t.Errorf("close: %v", err)
	}
	if err := a.Close(); err != nil {
		t.Errorf("second close: %v", err)
	}
	select {
	case <-a.Done():
	case <-time.After(time.Second):
		t.Error("Done was not closed")
	}
	if err := a.Send([]byte("x")); err == nil {
		t.Error("Send succeeded on a closed interface")
	}
}

// It satisfies the Interface contract, so it can be handed to a
// Transport like any other bearer.
func TestAutoInterfaceSatisfiesInterface(t *testing.T) {
	var _ Interface = NewAutoInterface(DefaultGroupID)
}

// Token vectors from tools/verify_auto_interface.py (OUR_LL fe80::1,
// PEER_LL fe80::2), i.e. hashlib.sha256(b"reticulum" + addr).
const (
	autoVecLL1    = "fe80::1"
	autoVecToken1 = "97b25576749ea936b0d8a8536ffaf442d157cf47d460dcf13c48b7bd18b6c163"
	autoVecLL2    = "fe80::2"
	autoVecToken2 = "2c0b6da352f65df10800f562d37e0d78c0e89124a902b9ef35857752a98d90a8"
)

func TestAutoInterfaceSpecConstants(t *testing.T) {
	// SPEC §8.6.2 / §8.6.3, as verify_auto_interface.py checks upstream.
	if DefaultDiscoveryPort != 29716 || NewAutoInterface("").unicastDiscoveryPort() != 29717 || DefaultDataPort != 42671 {
		t.Error("ports differ from SPEC §8.6.2")
	}
	if AutoInterfaceHWMTU != 1196 {
		t.Error("HW_MTU differs from SPEC §8.6.5")
	}
	if AutoAnnounceInterval != 1600*time.Millisecond || PeeringTimeout != 22*time.Second ||
		AutoPeerJobInterval != 4*time.Second || MulticastEchoTimeout != 6500*time.Millisecond {
		t.Error("intervals differ from SPEC §8.6.3")
	}
	if ReversePeeringInterval != 5200*time.Millisecond {
		t.Errorf("reverse peering interval = %v, want 5.2s (ANNOUNCE_INTERVAL x 3.25)", ReversePeeringInterval)
	}
	if AutoInitialPeeringWait != 1920*time.Millisecond {
		t.Errorf("initial peering wait = %v, want 1.92s", AutoInitialPeeringWait)
	}
}

func TestDiscoveryTokenVectors(t *testing.T) {
	for addr, want := range map[string]string{autoVecLL1: autoVecToken1, autoVecLL2: autoVecToken2} {
		if got := hex.EncodeToString(DiscoveryToken(DefaultGroupID, addr)); got != want {
			t.Errorf("token(%s) = %s, upstream = %s", addr, got, want)
		}
	}
}

// The configured address is normalised to the zone-less canonical text a
// receiver derives from the datagram's source (SPEC §8.6.4).
func TestNormalizeLinkLocal(t *testing.T) {
	cases := map[string]string{
		"fe80::1":                     "fe80::1",
		"fe80::1%eth0":                "fe80::1",
		"FE80:0:0:0:0:0:0:0001":       "fe80::1",
		" fe80::1c2b:3cff:fe4d:5e6f ": "fe80::1c2b:3cff:fe4d:5e6f",
		"fe80:4::1":                   "fe80::1", // BSD embedded scope
		"192.168.1.1":                 "",
		"nonsense":                    "",
	}
	for in, want := range cases {
		if got := NormalizeLinkLocal(in); got != want {
			t.Errorf("NormalizeLinkLocal(%q) = %q, want %q", in, got, want)
		}
	}
	a := NewAutoInterface(DefaultGroupID)
	if hex.EncodeToString(a.Token("fe80:0::1%eth9")) != autoVecToken1 {
		t.Error("Token did not normalise a zoned, non-canonical address")
	}
}

// Upstream compares data[:32] and ignores trailing bytes (SPEC §8.6.4).
func TestHandleDiscoveryAcceptsTrailingBytes(t *testing.T) {
	a := NewAutoInterface(DefaultGroupID)
	tok, _ := hex.DecodeString(autoVecToken2)
	if !a.HandleDiscovery(append(tok, make([]byte, 16)...), autoVecLL2, time.Now()) {
		t.Error("a valid token followed by trailing bytes was rejected")
	}
	if a.HandleDiscovery(tok[:31], autoVecLL1, time.Now()) {
		t.Error("a 31-byte token was accepted")
	}
}

// A token from our own address is our multicast echo, not a peer
// (SPEC §8.6.4), but it is recorded for carrier detection (§8.6.3).
func TestAutoInterfaceIgnoresOwnEcho(t *testing.T) {
	a := NewAutoInterface(DefaultGroupID)
	a.ifname, a.localAddr = "eth9", autoVecLL1
	now := time.Now()
	tok, _ := hex.DecodeString(autoVecToken1)
	if a.HandleDiscovery(tok, autoVecLL1, now) {
		t.Error("our own echoed token was accepted as a peer")
	}
	if a.HandleDiscovery(tok, "fe80::0:1%eth9", now) {
		t.Error("our own echoed token (zoned, non-canonical source) was accepted as a peer")
	}
	if n := len(a.Peers(now)); n != 0 {
		t.Errorf("peer count = %d after own echo, want 0", n)
	}
	if !a.lastEcho.Equal(now) {
		t.Error("own echo was not recorded")
	}
	tok2, _ := hex.DecodeString(autoVecToken2)
	if !a.HandleDiscovery(tok2, autoVecLL2, now) {
		t.Error("a real peer was rejected")
	}
}

type recordedWrite struct {
	data []byte
	dst  net.UDPAddr
}

type fakeUDPWriter struct {
	mu     sync.Mutex
	writes []recordedWrite
	err    error
}

func (f *fakeUDPWriter) WriteToUDP(b []byte, addr *net.UDPAddr) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.writes = append(f.writes, recordedWrite{append([]byte(nil), b...), *addr})
	return len(b), f.err
}

func (f *fakeUDPWriter) take() []recordedWrite {
	f.mu.Lock()
	defer f.mu.Unlock()
	w := f.writes
	f.writes = nil
	return w
}

// Every outgoing link-local destination carries the interface as its
// zone: without one Linux refuses the send with EINVAL. The multicast
// announce and the reverse-peering token are the exact 32-byte token
// (SPEC §8.6.4); data goes to the peer's data port (§8.6.5).
func TestAutoInterfaceOutgoingAddressesCarryZone(t *testing.T) {
	a := NewAutoInterface(DefaultGroupID)
	a.ifname, a.localAddr = "eth9", autoVecLL1
	w := &fakeUDPWriter{}
	a.out = w

	if err := a.announce(); err != nil {
		t.Fatal(err)
	}
	got := w.take()
	if len(got) != 1 {
		t.Fatalf("announce wrote %d datagrams", len(got))
	}
	if hex.EncodeToString(got[0].data) != autoVecToken1 {
		t.Errorf("announce body = %x, want token %s", got[0].data, autoVecToken1)
	}
	if got[0].dst.String() != "[ff12:0:d70b:fb1c:16e4:5e39:485e:31e1%eth9]:29716" {
		t.Errorf("announce destination = %s", got[0].dst.String())
	}

	// Peer learned from a zone-less source picks up the interface zone.
	tok2, _ := hex.DecodeString(autoVecToken2)
	t0 := time.Now()
	if !a.handleDiscovery(tok2, autoVecLL2, "eth9", t0) {
		t.Fatal("peer rejected")
	}
	if err := a.Send([]byte("packet")); err != nil {
		t.Fatal(err)
	}
	got = w.take()
	if len(got) != 1 || got[0].dst.String() != "[fe80::2%eth9]:42671" || string(got[0].data) != "packet" {
		t.Errorf("data send = %+v, want packet to [fe80::2%%eth9]:42671", got)
	}

	// Reverse peering (SPEC §8.6.2): nothing before 5.2s since the peer
	// was added, then our token to the peer's port 29717.
	a.peerJob(t0.Add(4 * time.Second))
	if got = w.take(); len(got) != 0 {
		t.Errorf("reverse peering sent %d datagrams before the interval", len(got))
	}
	a.peerJob(t0.Add(6 * time.Second))
	got = w.take()
	if len(got) != 1 || got[0].dst.String() != "[fe80::2%eth9]:29717" || hex.EncodeToString(got[0].data) != autoVecToken1 {
		t.Fatalf("reverse peering = %+v, want our token to [fe80::2%%eth9]:29717", got)
	}
	a.peerJob(t0.Add(8 * time.Second))
	if got = w.take(); len(got) != 0 {
		t.Error("reverse peering resent inside the interval")
	}
	a.peerJob(t0.Add(12 * time.Second))
	if got = w.take(); len(got) != 1 {
		t.Errorf("reverse peering not resent after the interval (%d writes)", len(got))
	}
}

// Send errors are reported, not swallowed.
func TestAutoInterfaceSendReportsErrors(t *testing.T) {
	a := NewAutoInterface(DefaultGroupID)
	a.ifname, a.localAddr = "eth9", autoVecLL1
	a.out = &fakeUDPWriter{err: errors.New("boom")}
	tok2, _ := hex.DecodeString(autoVecToken2)
	a.handleDiscovery(tok2, autoVecLL2, "", time.Now())
	if err := a.Send([]byte("x")); err == nil {
		t.Error("Send swallowed a write error")
	}
	if err := a.announce(); err == nil {
		t.Error("announce swallowed a write error")
	}
}

// Data is accepted only from a live, authenticated peer, which it
// refreshes (upstream process_incoming / refresh_peer).
func TestAutoInterfaceDataOnlyFromPeers(t *testing.T) {
	a := NewAutoInterface(DefaultGroupID)
	now := time.Now()
	if a.deliverFrom([]byte("stranger"), autoVecLL2, now) {
		t.Error("data from an unknown host was delivered")
	}
	tok2, _ := hex.DecodeString(autoVecToken2)
	a.HandleDiscovery(tok2, autoVecLL2, now)
	later := now.Add(PeeringTimeout - time.Second)
	if !a.deliverFrom([]byte("peer"), "fe80::2%eth9", later) {
		t.Fatal("data from a peer was refused")
	}
	if got := <-a.Inbox(); !bytes.Equal(got, []byte("peer")) {
		t.Errorf("inbox = %q", got)
	}
	// The data refreshed the peer, so it outlives the original timeout.
	if n := len(a.Peers(now.Add(PeeringTimeout + time.Second))); n != 1 {
		t.Errorf("peer count = %d, want 1 after a data refresh", n)
	}
}
