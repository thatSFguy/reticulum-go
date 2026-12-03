package rns

import (
	"bytes"
	"errors"
	"sync"
	"testing"
	"time"
)

// linkedPair is two Transports joined by a real §6 handshake, with the
// wire between them pumped by hand so a test can drop, reorder or
// inspect any packet.
type linkedPair struct {
	a, b         *Transport // a initiated, b responded
	ai, bi       *captureIface
	aLink, bLink *Link
	an, bn       int // packets already pumped from each side
}

func newLinkedPair(t *testing.T) *linkedPair {
	t.Helper()
	bob, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	p := &linkedPair{
		a: NewTransport(noopLogger{}), b: NewTransport(noopLogger{}),
		ai: newCaptureIface(), bi: newCaptureIface(),
	}
	p.a.AddInterface(p.ai)
	p.b.AddInterface(p.bi)
	sig := &LinkSignalling{MTU: 500, Mode: LinkModeAES256CBC}
	aLink, lrReq, err := p.a.linkManager.StartLinkAsInitiator(bob.DestinationHashFor(FullName("test", "channel")), sig)
	if err != nil {
		t.Fatal(err)
	}
	bLink, lrProof, err := p.b.linkManager.AcceptIncomingLinkRequest(lrReq, bob, sig)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.a.linkManager.HandleLRProof(lrProof, bob.PublicKey()[32:]); err != nil {
		t.Fatal(err)
	}
	p.aLink, p.bLink = aLink, bLink
	return p
}

// pump delivers every packet emitted so far in both directions until
// neither side emits anything new. drop, if non-nil, is consulted for
// each packet (fromA tells the direction); returning true loses it.
func (p *linkedPair) pump(t *testing.T, drop func(fromA bool, pkt *Packet) bool) {
	t.Helper()
	for round := 0; round < 100; round++ {
		moved := false
		for _, side := range []struct {
			from  *captureIface
			n     *int
			to    *Transport
			fromA bool
		}{{p.ai, &p.an, p.b, true}, {p.bi, &p.bn, p.a, false}} {
			pkts := side.from.Snapshot()
			for ; *side.n < len(pkts); *side.n++ {
				moved = true
				raw := pkts[*side.n]
				pkt, err := ParsePacket(raw)
				if err != nil {
					t.Fatalf("parse: %v", err)
				}
				if drop != nil && drop(side.fromA, pkt) {
					continue
				}
				side.to.dispatch(raw)
			}
		}
		if !moved {
			return
		}
	}
	t.Fatal("pump did not settle")
}

func isChannelPacket(p *Packet) bool {
	return p.PacketType == PacketData && p.Context == ContextChannel
}

func waitUntil(t *testing.T, d time.Duration, cond func() bool) bool {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return cond()
}

type msgLog struct {
	mu  sync.Mutex
	got []ChannelMessage
}

func (l *msgLog) add(_ *Channel, m ChannelMessage) {
	l.mu.Lock()
	l.got = append(l.got, m)
	l.mu.Unlock()
}

func (l *msgLog) snapshot() []ChannelMessage {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]ChannelMessage(nil), l.got...)
}

// End to end over a real link in both directions: send, prove, dispatch
// by type, and the per-direction sequence advances.
func TestChannelSendAndDispatch(t *testing.T) {
	p := newLinkedPair(t)
	ca, err := p.a.OpenChannel(p.aLink.ID)
	if err != nil {
		t.Fatal(err)
	}
	cb, err := p.b.OpenChannel(p.bLink.ID)
	if err != nil {
		t.Fatal(err)
	}
	var atB, atA msgLog
	cb.Handle(0x0042, atB.add)
	ca.Handle(0x0043, atA.add)

	for i := 0; i < 5; i++ {
		seq, err := ca.Send(0x0042, []byte{byte(i)})
		if err != nil {
			t.Fatalf("A send %d: %v", i, err)
		}
		if int(seq) != i {
			t.Errorf("sequence = %d, want %d — the counter must advance per emission", seq, i)
		}
		if _, err := cb.Send(0x0043, []byte{byte(i)}); err != nil {
			t.Fatalf("B send %d: %v", i, err)
		}
		p.pump(t, nil)
	}
	for name, log := range map[string]*msgLog{"responder": &atB, "initiator": &atA} {
		got := log.snapshot()
		if len(got) != 5 {
			t.Fatalf("%s handler saw %d messages, want 5", name, len(got))
		}
		for i, m := range got {
			if int(m.Sequence) != i || !bytes.Equal(m.Data, []byte{byte(i)}) {
				t.Errorf("%s message %d = %+v", name, i, m)
			}
		}
	}
	// Every envelope was proved, in both directions — the responder
	// validates the initiator's proofs against the ephemeral key from
	// the LINKREQUEST.
	if n := ca.Outstanding(); n != 0 {
		t.Errorf("initiator has %d envelopes awaiting proof", n)
	}
	if n := cb.Outstanding(); n != 0 {
		t.Errorf("responder has %d envelopes awaiting proof", n)
	}
}

// SPEC §6.8.4: every CHANNEL packet is proved, with the same proof a
// ContextNone packet gets — explicit form, over the CHANNEL packet's
// own hash. Before this the receiver never proved CHANNEL packets, so
// an upstream sender resent every message and tore the link down at
// its fifth try.
func TestChannelPacketIsProved(t *testing.T) {
	p := newLinkedPair(t)
	ca, _ := p.a.OpenChannel(p.aLink.ID)
	if _, err := p.b.OpenChannel(p.bLink.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := ca.Send(7, []byte("hi")); err != nil {
		t.Fatal(err)
	}
	sent, err := ParsePacket(p.ai.Snapshot()[0])
	if err != nil || !isChannelPacket(sent) {
		t.Fatalf("first emitted packet is not CHANNEL: %v", err)
	}
	hashable, _ := sent.HashablePart()
	want := sha256SumLen32(hashable)

	p.pump(t, nil)
	var proof *Packet
	for _, raw := range p.bi.Snapshot() {
		q, _ := ParsePacket(raw)
		if q != nil && q.PacketType == PacketProof && q.DestinationType == DestinationLink {
			proof = q
			break
		}
	}
	if proof == nil {
		t.Fatal("responder emitted no proof for a CHANNEL packet")
	}
	got, err := ValidateLinkProof(proof, p.bLink.responderIdentity.PublicKey()[32:])
	if err != nil {
		t.Fatalf("proof does not validate: %v", err)
	}
	if !bytes.Equal(got, want[:]) {
		t.Errorf("proof names %x, want the CHANNEL packet hash %x", got, want)
	}
	if ca.Outstanding() != 0 {
		t.Error("the proof did not settle the envelope")
	}
}

// Upstream does not prove a CHANNEL packet on a link with no channel
// open (RNS/Link.py:1270-1271), and neither do we.
func TestChannelPacketWithNoChannelIsNotProved(t *testing.T) {
	p := newLinkedPair(t)
	ca, _ := p.a.OpenChannel(p.aLink.ID)
	if _, err := ca.Send(7, []byte("hi")); err != nil {
		t.Fatal(err)
	}
	before := len(p.bi.Snapshot())
	p.pump(t, nil)
	for _, raw := range p.bi.Snapshot()[before:] {
		if q, _ := ParsePacket(raw); q != nil && q.PacketType == PacketProof {
			t.Fatal("proved a CHANNEL packet with no channel open")
		}
	}
}

// Send mirrors upstream's is_ready_to_send: when as many envelopes
// await proof as the window allows it refuses — without consuming a
// sequence number — and each proof widens the window by one.
func TestChannelWindowGatesSend(t *testing.T) {
	p := newLinkedPair(t)
	ca, _ := p.a.OpenChannel(p.aLink.ID)
	if _, err := p.b.OpenChannel(p.bLink.ID); err != nil {
		t.Fatal(err)
	}
	if w := ca.Window(); w != ChannelWindow {
		t.Fatalf("initial window = %d, want %d", w, ChannelWindow)
	}
	for i := 0; i < ChannelWindow; i++ {
		if _, err := ca.Send(1, []byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
	}
	if ca.IsReadyToSend() {
		t.Error("IsReadyToSend with a full window")
	}
	if _, err := ca.Send(1, []byte("x")); !errors.Is(err, ErrChannelNotReady) {
		t.Fatalf("send into a full window: err = %v, want ErrChannelNotReady", err)
	}
	p.pump(t, nil)
	if w := ca.Window(); w != ChannelWindow+2 {
		t.Errorf("window after 2 proofs = %d, want %d", w, ChannelWindow+2)
	}
	seq, err := ca.Send(1, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	if seq != ChannelWindow {
		t.Errorf("refused send consumed a sequence number: next is %d, want %d", seq, ChannelWindow)
	}
}

// A lost envelope is resent on timeout, re-encrypted (a new packet
// hash), and delivered exactly once.
func TestChannelRetransmitsALostEnvelope(t *testing.T) {
	p := newLinkedPair(t)
	ca, _ := p.a.OpenChannel(p.aLink.ID)
	cb, _ := p.b.OpenChannel(p.bLink.ID)
	var atB msgLog
	cb.Handle(9, atB.add)

	if _, err := ca.Send(9, []byte("again")); err != nil {
		t.Fatal(err)
	}
	dropped := 0
	p.pump(t, func(fromA bool, pkt *Packet) bool {
		if fromA && isChannelPacket(pkt) && dropped == 0 {
			dropped++
			return true
		}
		return false
	})
	if ca.Outstanding() != 1 {
		t.Fatal("envelope settled although its only transmission was lost")
	}
	if !waitUntil(t, 3*time.Second, func() bool { return len(p.ai.Snapshot()) > p.an }) {
		t.Fatal("no retransmission")
	}
	p.pump(t, nil)
	var hashes [][32]byte
	for _, raw := range p.ai.Snapshot() {
		if q, _ := ParsePacket(raw); q != nil && isChannelPacket(q) {
			h, _ := q.HashablePart()
			hashes = append(hashes, sha256SumLen32(h))
		}
	}
	if len(hashes) != 2 || hashes[0] == hashes[1] {
		t.Errorf("want two transmissions with distinct packet hashes (fresh IV), got %d", len(hashes))
	}
	if got := atB.snapshot(); len(got) != 1 || string(got[0].Data) != "again" {
		t.Errorf("receiver saw %+v, want the message exactly once", got)
	}
	if ca.Outstanding() != 0 {
		t.Error("retransmission was proved but the envelope is still outstanding")
	}
	if w := ca.Window(); w != ChannelWindow+1 {
		// One timeout cannot shrink below WINDOW_MIN; one proof grows by one.
		t.Errorf("window = %d, want %d", w, ChannelWindow+1)
	}
}

// After ChannelMaxTries unproved transmissions the sender tears the
// whole link down (RNS/Channel.py:469), as a local close: the consumer
// hears INITIATOR_CLOSED on the initiator, and the peer gets LINKCLOSE.
func TestChannelTearsDownLinkAfterMaxTries(t *testing.T) {
	p := newLinkedPair(t)
	ca, _ := p.a.OpenChannel(p.aLink.ID)
	reasons := make(chan byte, 4)
	p.a.linkManager.SetLinkClosedHandler(func(_ []byte, r byte) { reasons <- r })

	if _, err := ca.Send(1, []byte("void")); err != nil {
		t.Fatal(err)
	}
	var reason byte
	select {
	case reason = <-reasons:
	case <-time.After(10 * time.Second):
		t.Fatal("link not torn down after the retry limit")
	}
	if reason != TeardownInitiatorClosed {
		t.Errorf("reason = 0x%02x, want INITIATOR_CLOSED", reason)
	}
	var channelTx, linkClose int
	for _, raw := range p.ai.Snapshot() {
		q, _ := ParsePacket(raw)
		switch {
		case q == nil:
		case isChannelPacket(q):
			channelTx++
		case q.PacketType == PacketData && q.Context == ContextLinkClose:
			linkClose++
		}
	}
	if channelTx != ChannelMaxTries {
		t.Errorf("%d transmissions before teardown, want %d", channelTx, ChannelMaxTries)
	}
	if linkClose != 1 {
		t.Errorf("%d LINKCLOSE packets, want 1", linkClose)
	}
	if p.a.channelFor(p.aLink.ID) != nil {
		t.Error("channel outlived its link")
	}
}

// SPEC §6.8.4 receive window: out-of-order envelopes are buffered and
// released in order, duplicates dropped (but still proved), and the
// 16-bit sequence wraps.
func TestChannelReceiveOrdersAndDedups(t *testing.T) {
	c := &Channel{}
	seqs := func(ms []ChannelMessage) []int {
		var out []int
		for _, m := range ms {
			out = append(out, int(m.Sequence))
		}
		return out
	}
	m := func(s uint16) ChannelMessage { return ChannelMessage{Sequence: s} }

	if got := seqs(c.receive(m(1))); len(got) != 0 {
		t.Errorf("ahead-of-window envelope delivered early: %v", got)
	}
	if got := seqs(c.receive(m(1))); len(got) != 0 {
		t.Errorf("duplicate buffered envelope delivered: %v", got)
	}
	if got := seqs(c.receive(m(0))); len(got) != 2 || got[0] != 0 || got[1] != 1 {
		t.Errorf("gap fill released %v, want [0 1]", got)
	}
	if got := c.receive(m(0)); len(got) != 0 {
		t.Error("an already-delivered sequence was delivered again")
	}
	if got := c.receive(m(2 + ChannelWindowMax + 1)); len(got) != 0 || len(c.rxRing) != 0 {
		t.Error("an envelope beyond WINDOW_MAX was buffered")
	}

	// Wrap: next expected 65534.
	c = &Channel{rxNext: 65534}
	c.receive(m(0))
	c.receive(m(65535))
	if got := seqs(c.receive(m(65534))); len(got) != 3 || got[0] != 65534 || got[1] != 65535 || got[2] != 0 {
		t.Errorf("wrap released %v, want [65534 65535 0]", got)
	}
	if c.rxNext != 1 {
		t.Errorf("next expected after wrap = %d, want 1", c.rxNext)
	}
	// Far behind across the wrap is still behind.
	if got := c.receive(m(65000)); len(got) != 0 {
		t.Error("a stale pre-wrap sequence was delivered")
	}
}

// A message whose type has no handler still consumes its sequence, so
// the channel does not stall behind it (see Channel.dispatch).
func TestChannelUnregisteredTypeGoesToDefault(t *testing.T) {
	p := newLinkedPair(t)
	ca, _ := p.a.OpenChannel(p.aLink.ID)
	cb, _ := p.b.OpenChannel(p.bLink.ID)

	var registered, def msgLog
	cb.Handle(0x0001, registered.add)
	if _, err := ca.Send(0x0002, []byte("x")); err != nil {
		t.Fatal(err)
	}
	p.pump(t, nil)
	if len(registered.snapshot()) != 0 {
		t.Error("an unregistered type reached the wrong handler")
	}
	if _, err := ca.Send(0x0001, []byte("y")); err != nil {
		t.Fatal(err)
	}
	p.pump(t, nil)
	if len(registered.snapshot()) != 1 {
		t.Error("an unhandled message stalled the sequence behind it")
	}

	cb.HandleDefault(def.add)
	if _, err := ca.Send(0x0002, []byte("x")); err != nil {
		t.Fatal(err)
	}
	p.pump(t, nil)
	if len(def.snapshot()) != 1 {
		t.Errorf("default handler saw %d messages, want 1", len(def.snapshot()))
	}
}

func TestChannelStreamRoundTrip(t *testing.T) {
	p := newLinkedPair(t)
	ca, _ := p.a.OpenChannel(p.aLink.ID)
	cb, _ := p.b.OpenChannel(p.bLink.ID)

	var gotID uint16
	var gotEOF bool
	var gotData []byte
	cb.Handle(SMTStreamData, func(_ *Channel, m ChannelMessage) {
		id, eof, _, data, err := ParseStreamHeader(m.Data)
		if err != nil {
			t.Errorf("stream header: %v", err)
			return
		}
		gotID, gotEOF, gotData = id, eof, data
	})

	if _, err := ca.SendStream(77, []byte("chunk"), true); err != nil {
		t.Fatalf("SendStream: %v", err)
	}
	p.pump(t, nil)
	if gotID != 77 || !gotEOF || string(gotData) != "chunk" {
		t.Errorf("stream round trip gave id=%d eof=%t data=%q", gotID, gotEOF, gotData)
	}

	if _, err := ca.SendStream(1, bytes.Repeat([]byte{1}, StreamMaxDataLen+1), false); !errors.Is(err, ErrChannelMessageTooLarge) {
		t.Errorf("oversize chunk err = %v, want ErrChannelMessageTooLarge", err)
	}
}

// A channel is per link, and closing it stops delivery.
func TestChannelLifecycle(t *testing.T) {
	p := newLinkedPair(t)
	c1, err := p.b.OpenChannel(p.bLink.ID)
	if err != nil {
		t.Fatal(err)
	}
	c2, err := p.b.OpenChannel(p.bLink.ID)
	if err != nil {
		t.Fatal(err)
	}
	if c1 != c2 {
		t.Error("OpenChannel returned a second channel for the same link")
	}
	if _, err := p.b.OpenChannel(bytes.Repeat([]byte{0xEE}, IdentityHashLen)); err == nil {
		t.Error("opened a channel on an unknown link")
	}

	var seen msgLog
	c1.Handle(1, seen.add)
	ca, _ := p.a.OpenChannel(p.aLink.ID)
	if _, err := ca.Send(1, []byte("a")); err != nil {
		t.Fatal(err)
	}
	p.b.CloseChannel(p.bLink.ID)
	p.pump(t, nil)
	if len(seen.snapshot()) != 0 {
		t.Error("a message was dispatched after the channel was closed")
	}
	if c1.IsReadyToSend() {
		t.Error("a closed channel reports ready to send")
	}
}
