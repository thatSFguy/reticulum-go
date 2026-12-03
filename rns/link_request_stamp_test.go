package rns

import (
	"context"
	"testing"
)

// unstampedLinkRequest returns a LINKREQUEST to destHash whose key misses
// cost, as an RNS ≤ 1.6.1 initiator would send.
func unstampedLinkRequest(t *testing.T, destHash []byte, cost float64) *Packet {
	t.Helper()
	lm := NewLinkManager()
	for {
		_, pkt, err := lm.StartLinkAsInitiatorStamped(context.Background(), destHash, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		r, _ := ParseLinkRequest(pkt)
		if !LinkRequestStampValid(r, destHash, cost) {
			return pkt
		}
	}
}

func TestResponderEnforcesLinkRequestStamps(t *testing.T) {
	defer SetDefaultLinkCostForTesting(LRCost)() // these pin upstream\'s LR_COST
	id, _ := NewIdentity()
	destHash := DestinationHash(NameHash("rnsgo.lrtest"), id.Hash())

	setup := func(linkCost *float64) (*Transport, *fakeInterface) {
		iface := newFakeInterface()
		tr := NewTransport(nil)
		tr.AddInterface(iface)
		if err := tr.RegisterLocal(&LocalDestination{DestHash: destHash, Identity: id, OnPacket: func(*Packet) {}, LinkCost: linkCost}); err != nil {
			t.Fatal(err)
		}
		return tr, iface
	}
	answered := func(iface *fakeInterface) bool {
		for _, w := range iface.sentCopy() {
			if p, err := ParsePacket(w); err == nil && p.PacketType == PacketProof && p.Context == ContextLRProof {
				return true
			}
		}
		return false
	}

	// Default: LRCost required (SPEC §6.1.1 — even with no cost set).
	tr, iface := setup(nil)
	tr.handleLinkRequest(unstampedLinkRequest(t, destHash, LRCost))
	if answered(iface) {
		t.Fatal("unstamped LINKREQUEST answered under default enforcement")
	}
	_, stamped, err := NewLinkManager().StartLinkAsInitiatorStamped(context.Background(), destHash, nil, LRCost)
	if err != nil {
		t.Fatal(err)
	}
	tr.handleLinkRequest(stamped)
	if !answered(iface) {
		t.Fatal("LINKREQUEST stamped at LRCost refused")
	}

	// A destination asking 0 takes anything.
	zero := 0.0
	tr, iface = setup(&zero)
	tr.handleLinkRequest(unstampedLinkRequest(t, destHash, LRCost))
	if !answered(iface) {
		t.Fatal("LinkCost 0 refused an unstamped request")
	}

	// Enforcement off.
	tr, iface = setup(nil)
	tr.SetLinkRequestStampEnforcement(false)
	tr.handleLinkRequest(unstampedLinkRequest(t, destHash, LRCost))
	if !answered(iface) {
		t.Fatal("enforcement off refused an unstamped request")
	}
}

func TestStartLinkStampsAtCost(t *testing.T) {
	defer SetDefaultLinkCostForTesting(LRCost)() // these pin upstream\'s LR_COST
	dest := make([]byte, IdentityHashLen)
	_, pkt, err := NewLinkManager().StartLinkAsInitiatorStamped(context.Background(), dest, nil, 9.75)
	if err != nil {
		t.Fatal(err)
	}
	r, _ := ParseLinkRequest(pkt)
	if !LinkRequestStampValid(r, dest, 9.75) {
		t.Fatal("LINKREQUEST key misses the requested cost")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := NewLinkManager().StartLinkAsInitiatorStamped(ctx, dest, nil, 60); err == nil {
		t.Fatal("expected ErrLinkStampFailed on a cancelled grind")
	}
}
