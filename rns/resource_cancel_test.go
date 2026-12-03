package rns

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"
)

// SPEC §10.9 cancellation semantics (RNS 1.6.2, verified upstream by
// the spec repo's tools/verify_resource_wire.py check_cancel):
//   - an RCL arriving at the initiator ends the resource REJECTED (0x09),
//     not FAILED, and nothing is sent back;
//   - a receiver that gets an ICL answers with an RCL while the link is
//     active;
//   - a receiver refuses an advertisement with an RCL.

// countRcls returns how many captured packets are RESOURCE_RCL whose
// decrypted body is exactly hash.
func countRcls(t *testing.T, iface *captureIface, link *Link, hash []byte) int {
	t.Helper()
	n := 0
	for _, raw := range iface.Snapshot() {
		pkt, err := ParsePacket(raw)
		if err != nil || pkt.Context != ContextResourceRCL {
			continue
		}
		plain, err := LinkTokenDecrypt(pkt.Data, link.Signing, link.Encryption)
		if err != nil {
			t.Fatalf("RCL body did not decrypt: %v", err)
		}
		if bytes.Equal(plain, hash) {
			n++
		}
	}
	return n
}

func TestSenderRCLIsRejectedNotCancelled(t *testing.T) {
	link, tp, iface := makeActiveTestLink(t)
	body := bytes.Repeat([]byte{0x99}, 600)
	rs, err := NewResourceSender(tp, link, body, nil, noopLogger{})
	if err != nil {
		t.Fatal(err)
	}
	if err := tp.linkManager.registerResourceSender(link.ID, rs.ResourceHash(), rs); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	runDone := make(chan error, 1)
	go func() { runDone <- rs.Run(ctx) }()
	if !iface.WaitForN(1, time.Now().Add(2*time.Second)) {
		t.Fatal("sender did not broadcast ADV")
	}
	sent := len(iface.Snapshot())

	// Through the dispatcher, exactly as an inbound RCL arrives.
	rcl, err := BuildResourceCancel(rs.ResourceHash())
	if err != nil {
		t.Fatal(err)
	}
	tp.handleResourceCancelInbound(link, rcl, false)

	select {
	case err := <-runDone:
		if !errors.Is(err, ErrResourceRejected) {
			t.Errorf("Run returned %v, want ErrResourceRejected", err)
		}
		// Callers written before ErrResourceRejected existed test for
		// ErrResourceCancelled; that must keep working.
		if !errors.Is(err, ErrResourceCancelled) {
			t.Errorf("ErrResourceRejected no longer satisfies errors.Is(err, ErrResourceCancelled)")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not exit after RCL")
	}
	if st := rs.State(); st != ResourceStateRejected {
		t.Errorf("state = %s, want rejected", st)
	}
	if !errors.Is(rs.Err(), ErrResourceRejected) {
		t.Errorf("Err() = %v, want ErrResourceRejected", rs.Err())
	}
	// "It sends nothing back" (§10.9).
	if got := len(iface.Snapshot()); got != sent {
		t.Errorf("sender emitted %d packets after the RCL, want none", got-sent)
	}
}

// A local teardown is not a rejection: it stays ErrResourceCancelled
// alone, so a caller can tell "the peer said no" from "the link died".
func TestSenderTeardownIsCancelledNotRejected(t *testing.T) {
	link, tp, iface := makeActiveTestLink(t)
	rs, err := NewResourceSender(tp, link, bytes.Repeat([]byte{0x98}, 600), nil, noopLogger{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	runDone := make(chan error, 1)
	go func() { runDone <- rs.Run(ctx) }()
	if !iface.WaitForN(1, time.Now().Add(2*time.Second)) {
		t.Fatal("sender did not broadcast ADV")
	}
	rs.HandleCancel()
	select {
	case err := <-runDone:
		if !errors.Is(err, ErrResourceCancelled) || errors.Is(err, ErrResourceRejected) {
			t.Errorf("Run returned %v, want ErrResourceCancelled and not ErrResourceRejected", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not exit after cancel")
	}
}

func TestReceiverAnswersICLWithRCL(t *testing.T) {
	rr, iface := makeTestReceiver(t, 4, 4)
	if err := rr.transport.linkManager.registerResourceReceiver(rr.link.ID, rr.resourceHash, rr); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	runDone := make(chan error, 1)
	go func() { runDone <- rr.Run(ctx) }()
	if !iface.WaitForN(1, time.Now().Add(2*time.Second)) {
		t.Fatal("receiver did not emit its initial REQ")
	}

	icl, err := BuildResourceCancel(rr.resourceHash)
	if err != nil {
		t.Fatal(err)
	}
	rr.transport.handleResourceCancelInbound(rr.link, icl, true)

	select {
	case err := <-runDone:
		if !errors.Is(err, ErrResourceCancelled) {
			t.Errorf("Run returned %v, want ErrResourceCancelled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not exit after ICL")
	}
	if n := countRcls(t, iface, rr.link, rr.resourceHash); n != 1 {
		t.Errorf("%d RCLs after an ICL, want exactly 1 (SPEC §10.9)", n)
	}
}

// Teardown is not an ICL: the link is going away and nothing is said.
func TestReceiverTeardownSendsNoRCL(t *testing.T) {
	rr, iface := makeTestReceiver(t, 4, 4)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	runDone := make(chan error, 1)
	go func() { runDone <- rr.Run(ctx) }()
	if !iface.WaitForN(1, time.Now().Add(2*time.Second)) {
		t.Fatal("receiver did not emit its initial REQ")
	}
	rr.HandleCancel()
	select {
	case <-runDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not exit after cancel")
	}
	if n := countRcls(t, iface, rr.link, rr.resourceHash); n != 0 {
		t.Errorf("%d RCLs on a local teardown, want none", n)
	}
}

// An advertisement over one of our caps names its resource, so it is
// refused with an RCL rather than dropped — otherwise the sender keeps
// re-advertising and its application sees a timeout, not a rejection.
func TestOverCapAdvertisementIsAnsweredWithRCL(t *testing.T) {
	base := func() *ResourceAdvertisement {
		return &ResourceAdvertisement{
			TransferSize: 100, DataSize: 100, NumParts: 1,
			Hash:         bytes.Repeat([]byte{0x61}, 32),
			RandomHash:   bytes.Repeat([]byte{0x62}, ResourceRandomHashSize),
			OriginalHash: bytes.Repeat([]byte{0x61}, 32),
			SegmentIndex: 1, TotalSegments: 1,
			Flags:   int(ResourceFlagEncrypted),
			Hashmap: bytes.Repeat([]byte{0x63}, ResourceMapHashLen),
		}
	}
	cases := map[string]func(a *ResourceAdvertisement){
		"t over cap": func(a *ResourceAdvertisement) { a.TransferSize = MaxAcceptedResourceSize + 1 },
		"d over cap": func(a *ResourceAdvertisement) { a.DataSize = MaxAcceptedResourceSize + 1 },
		"n over cap": func(a *ResourceAdvertisement) {
			a.NumParts = MaxAcceptedResourceParts + 1
			a.Hashmap = bytes.Repeat([]byte{0x63}, a.NumParts*ResourceMapHashLen)
		},
		"l over cap": func(a *ResourceAdvertisement) {
			a.TotalSegments = MaxAcceptedResourceSegments + 1
			a.Flags |= int(ResourceFlagSplit)
		},
		"metadata": func(a *ResourceAdvertisement) { a.Flags |= int(ResourceFlagHasMetadata) },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			link, tp, iface := makeActiveTestLink(t)
			adv := base()
			mutate(adv)
			body, err := PackResourceAdv(adv)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ParseResourceAdv(body); err == nil {
				t.Fatal("test advertisement is not actually refused")
			}
			tp.handleResourceAdv(link, body)
			if n := countRcls(t, iface, link, adv.Hash); n != 1 {
				t.Errorf("%d RCLs, want 1", n)
			}
			if n := tp.linkManager.countReceiversForLink(link.ID); n != 0 {
				t.Errorf("%d receivers opened for a refused advertisement", n)
			}
		})
	}

	// Too malformed to name a resource: nothing to cite, so silence.
	link, tp, iface := makeActiveTestLink(t)
	tp.handleResourceAdv(link, []byte{0x81, 0xa1, 'h', 0xc4, 0x02, 0x01, 0x02})
	if got := len(iface.Snapshot()); got != 0 {
		t.Errorf("%d packets emitted for an advertisement with no usable h, want 0", got)
	}
}
