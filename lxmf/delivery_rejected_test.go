package lxmf

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/thatSFguy/reticulum-go/rns"
)

// A DIRECT message past MaxEfficientSize goes as a §10.11 split resource
// (SPEC §10.4 `d` = the total on every segment, s set on every segment)
// and arrives whole. Before, Send refused such a body at the sender's
// single-segment part cap, and our receiver refused an upstream one.
func TestSendSplitResourceDelivers(t *testing.T) {
	if testing.Short() {
		t.Skip("moves ~1 MiB through the in-process wire")
	}
	f := newTwoNodeFixture(t)
	big := bytes.Repeat([]byte("s"), rns.MaxEfficientSize+1000)
	if err := f.delA.Send(f.delB.Hash(), nil, big, nil); err != nil {
		t.Fatalf("Send: %v", err)
	}
	f.waitForReceivedCount(t, 1, 10*time.Second)
	if got := f.snapshotReceived()[0]; !bytes.Equal(got.Content, big) {
		t.Errorf("delivered %d bytes, want %d", len(got.Content), len(big))
	}
}

// A DIRECT message whose Resource the recipient refuses with RCL is not
// a transient failure: upstream ends it REJECTED and never retries
// (LXMF/LXMessage.py __resource_concluded; SPEC §10.9). Send must say so
// distinctly from a timeout, so a retry queue can drop it.
//
// Bob refuses multi-segment resources (SetMaxResourceSegments(1)), and
// alice sends a body past MaxEfficientSize, which goes as a §10.11 split
// resource — refused at its first advertisement.
func TestSendRejectedResourceIsErrDeliveryRejected(t *testing.T) {
	f := newTwoNodeFixture(t)
	f.tB.SetMaxResourceSegments(1)

	big := bytes.Repeat([]byte("r"), rns.MaxEfficientSize+1000)
	err := f.delA.Send(f.delB.Hash(), nil, big, nil)
	if err == nil {
		t.Fatal("Send succeeded; bob should have refused the split resource")
	}
	if !errors.Is(err, ErrDeliveryRejected) {
		t.Errorf("err = %v, want ErrDeliveryRejected", err)
	}
	if !errors.Is(err, rns.ErrResourceRejected) {
		t.Errorf("err = %v, want rns.ErrResourceRejected in the chain", err)
	}
	if errors.Is(err, ErrDeliveryProofTimeout) {
		t.Error("a rejection must not look like a timeout")
	}
}
