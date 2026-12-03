package rns

import (
	"math"
	"testing"
	"time"
)

// SPEC §6.7.1: keepalive = clamp(rtt × 360/1.75, 5, 360) seconds, and
// 360 before the RTT is known (RNS/Link.py:908-910).
func TestLinkKeepaliveForRTT(t *testing.T) {
	for _, tc := range []struct {
		rtt, want time.Duration
	}{
		{0, 360 * time.Second},
		{time.Millisecond, 5 * time.Second},
		{10 * time.Millisecond, 5 * time.Second},
		{350 * time.Millisecond, 72 * time.Second},
		{875 * time.Millisecond, 180 * time.Second},
		{1750 * time.Millisecond, 360 * time.Second},
		{10 * time.Second, 360 * time.Second},
	} {
		if got := LinkKeepaliveForRTT(tc.rtt); got != tc.want {
			t.Errorf("LinkKeepaliveForRTT(%v) = %v, want %v", tc.rtt, got, tc.want)
		}
	}
}

func TestParseMsgpackFloat(t *testing.T) {
	f64, _ := msgpackMarshalFloat64(0.0425)
	if v, err := parseMsgpackFloat(f64); err != nil || v != 0.0425 {
		t.Errorf("float64: %v, %v", v, err)
	}
	if v, err := parseMsgpackFloat([]byte{0xca, 0x3f, 0x80, 0x00, 0x00}); err != nil || v != 1 {
		t.Errorf("float32: %v, %v", v, err)
	}
	if v, err := parseMsgpackFloat([]byte{0x02}); err != nil || v != 2 {
		t.Errorf("fixint: %v, %v", v, err)
	}
	nan, _ := msgpackMarshalFloat64(math.NaN())
	neg, _ := msgpackMarshalFloat64(-1)
	for _, bad := range [][]byte{nil, {0xcb}, nan, neg, {0xc0}} {
		if _, err := parseMsgpackFloat(bad); err == nil {
			t.Errorf("accepted %x", bad)
		}
	}
}

// The RTT exchange end to end: the initiator measures LINKREQUEST →
// LRPROOF and reports it in the LRRTT; the responder takes
// max(measured, reported) and authenticates the link on it.
func TestLRRTTSetsResponderRTT(t *testing.T) {
	p := newLinkedPair(t)
	if p.aLink.RTT() <= 0 {
		t.Fatal("initiator did not measure an RTT")
	}
	// A slow-looking initiator report must win over the responder's
	// own (near-zero, in-process) measurement.
	pkt, err := BuildLinkRTT(p.aLink.ID, p.aLink.Signing, p.aLink.Encryption, 0.7)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := pkt.Pack()
	p.b.dispatch(raw)
	if got := p.bLink.RTT(); got < 700*time.Millisecond || got > 800*time.Millisecond {
		t.Errorf("responder RTT = %v, want max(measured, 0.7s)", got)
	}
	if want := LinkKeepaliveForRTT(700 * time.Millisecond); p.bLink.Keepalive() < want {
		t.Errorf("responder keepalive %v, want >= %v", p.bLink.Keepalive(), want)
	}
	p.bLink.mu.Lock()
	auth := p.bLink.authenticated
	p.bLink.mu.Unlock()
	if !auth {
		t.Error("an authentic LRRTT did not authenticate the link")
	}
	// A second LRRTT changes nothing.
	pkt2, _ := BuildLinkRTT(p.aLink.ID, p.aLink.Signing, p.aLink.Encryption, 5)
	raw2, _ := pkt2.Pack()
	p.b.dispatch(raw2)
	if got := p.bLink.RTT(); got > 800*time.Millisecond {
		t.Errorf("a second LRRTT moved the RTT to %v", got)
	}
}

func sentKeepalives(i *captureIface) (pings, pongs int) {
	for _, raw := range i.Snapshot() {
		q, _ := ParsePacket(raw)
		if q == nil || q.PacketType != PacketData || q.Context != ContextKeepalive || len(q.Data) != 1 {
			continue
		}
		switch q.Data[0] {
		case keepalivePing:
			pings++
		case keepalivePong:
			pongs++
		}
	}
	return
}

func setClocks(l *Link, f func(l *Link)) {
	l.mu.Lock()
	f(l)
	l.mu.Unlock()
}

// The bug this replaces: sending a keepalive bumped LastActivity, so the
// idle close never fired on a dead peer — a link we were pinging looked
// alive forever. Now only the peer's traffic counts, and a silent peer
// goes STALE at 2 × keepalive and is closed with TIMEOUT after the 5s
// grace (SPEC §6.7.2), with a LINKCLOSE.
func TestSilentPeerGoesStaleThenTimesOut(t *testing.T) {
	p := newLinkedPair(t)
	reasons := make(chan byte, 2)
	p.a.linkManager.SetLinkClosedHandler(func(_ []byte, r byte) { reasons <- r })
	ka := p.aLink.Keepalive()
	if ka != LinkKeepaliveMin {
		t.Fatalf("in-process link keepalive = %v, want the %v floor", ka, LinkKeepaliveMin)
	}

	base := time.Now()
	// Just past keepalive: a ping, not stale.
	p.a.sweepLinksAt(base.Add(ka+time.Millisecond), 0, time.Hour)
	if pings, _ := sentKeepalives(p.ai); pings != 1 {
		t.Fatalf("pings after keepalive = %d, want 1", pings)
	}
	if p.aLink.IsStale() {
		t.Fatal("stale after one keepalive interval")
	}
	// Our own ping must not count as life.
	p.aLink.mu.Lock()
	inbound, activity := p.aLink.lastInbound, p.aLink.LastActivity
	p.aLink.mu.Unlock()
	if inbound.After(base) || activity.After(base) {
		t.Error("sending a keepalive refreshed the inbound/idle clock")
	}

	// 2 × keepalive of silence: STALE.
	staleAt := base.Add(2*ka + time.Millisecond)
	p.a.sweepLinksAt(staleAt, 0, time.Hour)
	if !p.aLink.IsStale() {
		t.Fatal("not stale after 2 × keepalive of silence")
	}
	// Inside the grace: still open.
	p.a.sweepLinksAt(staleAt.Add(LinkStaleGrace-time.Millisecond), 0, time.Hour)
	select {
	case r := <-reasons:
		t.Fatalf("closed inside the grace window (reason 0x%02x)", r)
	default:
	}
	p.a.sweepLinksAt(staleAt.Add(LinkStaleGrace), 0, time.Hour)
	select {
	case r := <-reasons:
		if r != TeardownTimeout {
			t.Errorf("reason = 0x%02x, want TIMEOUT", r)
		}
	default:
		t.Fatal("stale link not closed after the grace window")
	}
}

// Any inbound packet during the grace puts a STALE link back to normal
// (RNS/Link.py:1060).
func TestInboundDuringGraceRevivesStaleLink(t *testing.T) {
	p := newLinkedPair(t)
	closed := 0
	p.b.linkManager.SetLinkClosedHandler(func([]byte, byte) { closed++ })
	// Authenticate the responder link the way a real initiator does.
	rtt, _ := BuildLinkRTT(p.aLink.ID, p.aLink.Signing, p.aLink.Encryption, 0.001)
	raw, _ := rtt.Pack()
	p.b.dispatch(raw)

	ka := p.bLink.Keepalive()
	future := time.Now().Add(2*ka + time.Second)
	p.b.sweepLinksAt(future, 0, time.Hour)
	if !p.bLink.IsStale() {
		t.Fatal("responder not stale")
	}
	ping, _ := BuildLinkKeepalive(p.bLink.ID)
	pr, _ := ping.Pack()
	p.b.dispatch(pr)
	if p.bLink.IsStale() {
		t.Fatal("an inbound keepalive did not revive the stale link")
	}
	p.b.sweepLinksAt(time.Now().Add(LinkStaleGrace+time.Second), 0, time.Hour)
	if closed != 0 {
		t.Error("a revived link was closed")
	}
}

// SPEC §6.7.1: an initiator discards an inbound 0xFF before touching any
// timer, and never pongs.
func TestInitiatorIgnoresInboundPing(t *testing.T) {
	p := newLinkedPair(t)
	setClocks(p.aLink, func(l *Link) {
		l.lastInbound = time.Time{}
		l.LastActivity = time.Time{}
	})
	ping, _ := BuildLinkKeepalive(p.aLink.ID)
	raw, _ := ping.Pack()
	p.a.dispatch(raw)
	p.aLink.mu.Lock()
	in, act := p.aLink.lastInbound, p.aLink.LastActivity
	p.aLink.mu.Unlock()
	if !in.IsZero() || !act.IsZero() {
		t.Error("an inbound ping refreshed an initiator's clocks")
	}
	if pings, pongs := sentKeepalives(p.ai); pings+pongs != 0 {
		t.Error("an initiator answered a ping")
	}
	// A pong, on the other hand, is life.
	pong, _ := BuildLinkKeepalivePong(p.aLink.ID)
	raw, _ = pong.Pack()
	p.a.dispatch(raw)
	p.aLink.mu.Lock()
	in = p.aLink.lastInbound
	p.aLink.mu.Unlock()
	if in.IsZero() {
		t.Error("an inbound pong did not refresh the initiator")
	}
}

// SPEC §6.7.1: the responder pongs only when it has sent nothing on the
// link for `keepalive` (RNS/Link.py:1254).
func TestResponderPongsOnlyAfterOutboundSilence(t *testing.T) {
	p := newLinkedPair(t)
	rtt, _ := BuildLinkRTT(p.aLink.ID, p.aLink.Signing, p.aLink.Encryption, 0.001)
	raw, _ := rtt.Pack()
	p.b.dispatch(raw)
	ping, _ := BuildLinkKeepalive(p.bLink.ID)
	pr, _ := ping.Pack()

	setClocks(p.bLink, func(l *Link) { l.lastOutbound = time.Now() })
	p.b.dispatch(pr)
	if _, pongs := sentKeepalives(p.bi); pongs != 0 {
		t.Fatal("responder ponged although it had just sent something")
	}
	setClocks(p.bLink, func(l *Link) {
		l.lastOutbound = time.Now().Add(-LinkKeepaliveMax - time.Second)
		l.CreatedAt = l.lastOutbound
	})
	p.b.dispatch(pr)
	if _, pongs := sentKeepalives(p.bi); pongs != 1 {
		t.Fatalf("responder pongs after outbound silence = %d, want 1", pongs)
	}
	// The pong itself is outbound traffic: an immediate second ping
	// gets no pong.
	p.b.dispatch(pr)
	if _, pongs := sentKeepalives(p.bi); pongs != 1 {
		t.Error("responder ponged twice inside one keepalive interval")
	}
	// Responders never originate keepalives.
	p.b.sweepLinksAt(time.Now().Add(LinkKeepaliveMax), 0, time.Hour)
	if pings, _ := sentKeepalives(p.bi); pings != 0 {
		t.Error("a responder originated a ping")
	}
}

// An unauthenticated responder link — a LINKREQUEST nobody followed up —
// cannot be held open with forged keepalives, and goes stale on the
// pre-RTT 360s keepalive.
func TestUnauthenticatedLinkIgnoresKeepalives(t *testing.T) {
	p := newLinkedPair(t)
	ping, _ := BuildLinkKeepalive(p.bLink.ID)
	raw, _ := ping.Pack()
	p.b.dispatch(raw)
	p.bLink.mu.Lock()
	in := p.bLink.lastInbound
	p.bLink.mu.Unlock()
	if !in.IsZero() {
		t.Error("a keepalive refreshed an unauthenticated link")
	}
	p.b.sweepLinksAt(time.Now().Add(2*LinkKeepaliveMax+time.Second), 0, time.Hour)
	if !p.bLink.IsStale() {
		t.Error("an unauthenticated link did not go stale")
	}
}

// The initiator pings on the RTT-derived cadence, not a fixed timer;
// SetLinkLifetime's keepalive only caps it.
func TestKeepaliveCapOnlyShortens(t *testing.T) {
	p := newLinkedPair(t)
	p.aLink.mu.Lock()
	p.aLink.rtt = 875 * time.Millisecond // keepalive 180s
	p.aLink.mu.Unlock()
	now := time.Now()
	p.a.sweepLinksAt(now.Add(100*time.Second), 0, time.Hour)
	if pings, _ := sentKeepalives(p.ai); pings != 0 {
		t.Fatal("pinged before the RTT-derived keepalive")
	}
	p.a.sweepLinksAt(now.Add(100*time.Second), 60*time.Second, time.Hour)
	if pings, _ := sentKeepalives(p.ai); pings != 1 {
		t.Fatal("a 60s cap did not bring the ping forward")
	}
	// …but staleness still follows 2 × the derived 180s.
	if p.aLink.IsStale() {
		t.Error("the ping cap shortened the stale time")
	}
}
