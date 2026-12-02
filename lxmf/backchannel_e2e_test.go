package lxmf

import (
	"bytes"
	"sync"
	"testing"
	"time"

	"github.com/thatSFguy/reticulum-go/rns"
)

// backchannel_e2e_test.go: replies over the link the peer opened
// (SPEC §6.7.6 LINKIDENTIFY; flows/send-link-lxmf.md step 9 and
// flows/receive-link-lxmf.md step 8). Upstream LXMF identifies on its
// delivery link once a DIRECT message over it is proved, and the
// recipient records the link in backchannel_links so its replies need
// no LINKREQUEST of their own.

// newIdentifyingFixture is a twoNodeFixture whose alice identifies on
// every link she opens, as an upstream LXMF sender does after its first
// delivery, and as fwdsvc does on every link via SetInitiatorIdentity.
func newIdentifyingFixture(t *testing.T) (*twoNodeFixture, func() []*Message) {
	t.Helper()
	f := newTwoNodeFixture(t)
	f.tA.SetInitiatorIdentity(f.alice)

	var (
		mu  sync.Mutex
		got []*Message
	)
	f.delA.OnMessage = func(m *Message) {
		mu.Lock()
		got = append(got, &Message{
			SourceHash: append([]byte(nil), m.SourceHash...),
			Content:    append([]byte(nil), m.Content...),
		})
		mu.Unlock()
	}
	return f, func() []*Message {
		mu.Lock()
		defer mu.Unlock()
		return append([]*Message(nil), got...)
	}
}

// openIdentifiedLink has alice send bob one link-sized message and waits
// until bob has bound alice's link as a backchannel to alice.
func openIdentifiedLink(t *testing.T, f *twoNodeFixture) *rns.Link {
	t.Helper()
	if err := f.delA.Send(f.delB.Hash(), nil, bytes.Repeat([]byte("alice -> bob "), 50), nil); err != nil {
		t.Fatalf("alice Send: %v", err)
	}
	f.waitForReceivedCount(t, 1, 2*time.Second)
	var bc *rns.Link
	if !waitFor(2*time.Second, func() bool {
		bc = f.tB.LinkManager().ActiveTo(f.delA.Hash())
		return bc != nil
	}) {
		t.Fatal("bob never bound alice's identified link as a backchannel")
	}
	if bc.IsInitiator() {
		t.Fatal("bob's route to alice should be alice's link (responder side), not one bob opened")
	}
	return bc
}

// TestBackchannelReplyRidesPeersLink: bob's reply goes over the link
// alice opened — bob never opens a link of his own — and alice receives
// it on her initiator-side link. Covers small (single link DATA) and
// large (Resource, §10) replies.
func TestBackchannelReplyRidesPeersLink(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reply []byte
	}{
		{"small", []byte("short reply")},
		{"resource", bytes.Repeat([]byte("bob -> alice "), 60)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, receivedOnA := newIdentifyingFixture(t)
			bc := openIdentifiedLink(t, f)

			if err := f.delB.Send(f.delA.Hash(), nil, tc.reply, nil); err != nil {
				t.Fatalf("bob Send over backchannel: %v", err)
			}
			if !waitFor(2*time.Second, func() bool { return len(receivedOnA()) == 1 }) {
				t.Fatalf("alice never received bob's reply (got %d)", len(receivedOnA()))
			}
			got := receivedOnA()[0]
			if !bytes.Equal(got.Content, tc.reply) || !bytes.Equal(got.SourceHash, f.delB.Hash()) {
				t.Errorf("reply mismatch: content ok=%v source ok=%v",
					bytes.Equal(got.Content, tc.reply), bytes.Equal(got.SourceHash, f.delB.Hash()))
			}
			if n := f.tB.LinkManager().ActiveCount(); n != 1 {
				t.Errorf("bob should still have only alice's link, has %d active", n)
			}
			if again := f.tB.LinkManager().ActiveTo(f.delA.Hash()); again == nil || !bytes.Equal(again.ID, bc.ID) {
				t.Error("bob's route to alice changed after the reply")
			}
		})
	}
}

// TestNoBackchannelWithoutIdentify: if alice never identifies, bob has
// no backchannel and falls back to opening his own link, as before.
func TestNoBackchannelWithoutIdentify(t *testing.T) {
	f := newTwoNodeFixture(t)
	if err := f.delA.Send(f.delB.Hash(), nil, bytes.Repeat([]byte("x"), 600), nil); err != nil {
		t.Fatalf("alice Send: %v", err)
	}
	f.waitForReceivedCount(t, 1, 2*time.Second)
	time.Sleep(100 * time.Millisecond)
	if l := f.tB.LinkManager().ActiveTo(f.delA.Hash()); l != nil {
		t.Fatal("an unidentified link must not be offered as a backchannel")
	}
}

// TestSetBackchannelRefusesUnidentifiedLink: the binding is only
// allowed once the peer has proved an identity on the link, so a peer
// cannot nominate a link as somebody else's return path.
func TestSetBackchannelRefusesUnidentifiedLink(t *testing.T) {
	f := newTwoNodeFixture(t)
	if err := f.delA.Send(f.delB.Hash(), nil, bytes.Repeat([]byte("x"), 600), nil); err != nil {
		t.Fatalf("alice Send: %v", err)
	}
	f.waitForReceivedCount(t, 1, 2*time.Second)
	aLink := f.tA.LinkManager().ActiveTo(f.delB.Hash())
	if aLink == nil {
		t.Fatal("no alice link")
	}
	if err := f.tB.LinkManager().SetBackchannel(aLink.ID, f.delA.Hash()); err == nil {
		t.Fatal("SetBackchannel accepted a link whose peer never identified")
	}
	if err := f.tA.LinkManager().SetBackchannel(aLink.ID, f.delB.Hash()); err == nil {
		t.Fatal("SetBackchannel accepted an initiator-side link")
	}
}
