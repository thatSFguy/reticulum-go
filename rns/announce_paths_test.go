package rns

import (
	"bytes"
	"encoding/hex"
	"testing"
	"time"
)

// SPEC §4.1: rebuilding an announce within the same second must still
// yield a strictly newer timebase, or receivers drop it (§4.5 step 6.3).
func TestAnnounceTimebaseStrictlyIncreases(t *testing.T) {
	id, _ := NewIdentity()
	a1, err := BuildAnnounce(id, "lxmf.delivery", []byte{0x01}, nil)
	if err != nil {
		t.Fatal(err)
	}
	a2, _ := BuildAnnounce(id, "lxmf.delivery", []byte{0x02}, nil)
	p1, _ := ParseAnnounce(a1)
	p2, _ := ParseAnnounce(a2)
	e1, _ := p1.EmittedAt()
	e2, _ := p2.EmittedAt()
	if !e2.After(e1) {
		t.Fatalf("second announce emitted at %v, not after %v", e2, e1)
	}

	tr := NewTransport(nil)
	tr.handleAnnounce(a1)
	tr.handleAnnounce(a2)
	if k := tr.Recall(a1.DestHash); k == nil || !bytes.Equal(k.AppData, []byte{0x02}) {
		t.Fatal("the newer announce did not replace the cached one")
	}
}

// SPEC §4.5 step 6.3: a replayed older announce is dropped outright, so
// it cannot roll back app_data (and with it the announced stamp cost).
func TestOlderAnnounceCannotRollBackAppData(t *testing.T) {
	id, _ := NewIdentity()
	old, _ := BuildAnnounce(id, "lxmf.delivery", []byte{0x01}, nil)
	cur, _ := BuildAnnounce(id, "lxmf.delivery", []byte{0x02}, nil)

	tr := NewTransport(nil)
	tr.handleAnnounce(cur)
	tr.handleAnnounce(old)
	k := tr.Recall(cur.DestHash)
	if k == nil || !bytes.Equal(k.AppData, []byte{0x02}) {
		t.Fatalf("replayed older announce changed app_data to %x", k.AppData)
	}
}

// SPEC §12.4.2: a never-used multi-hop path expires after 12 minutes
// on a leaf; a used one lasts PathTimeout; hops 0 never expires.
func TestPathExpiry(t *testing.T) {
	now := time.Now()
	k := &KnownIdentity{Hops: 2, PathLearnedAt: now.Add(-13 * time.Minute)}
	if !pathExpired(k, now) {
		t.Error("unused 13-minute-old path not expired")
	}
	k.PathUsedAt = now.Add(-time.Minute)
	if pathExpired(k, now) {
		t.Error("used path expired before PathTimeout")
	}
	k.PathLearnedAt = now.Add(-PathTimeout - time.Minute)
	if !pathExpired(k, now) {
		t.Error("path older than PathTimeout not expired")
	}
	if pathExpired(&KnownIdentity{Hops: 0, PathLearnedAt: now.Add(-PathTimeout * 2)}, now) {
		t.Error("direct neighbour judged expired")
	}
	if pathExpired(&KnownIdentity{Hops: 3}, now) {
		t.Error("entry without PathLearnedAt judged expired")
	}
}

func TestUsePathMarksAndReportsExpiry(t *testing.T) {
	tr := NewTransport(nil)
	id, _ := NewIdentity()
	a, _ := BuildAnnounce(id, "lxmf.delivery", nil, nil)
	tr.handleAnnounce(a)
	dh := a.DestHash

	tr.mu.Lock()
	k := tr.known[hex.EncodeToString(dh)]
	k.Hops = 2
	k.PathLearnedAt = time.Now().Add(-time.Minute)
	tr.mu.Unlock()
	if !tr.UsePath(dh) {
		t.Fatal("fresh path reported expired")
	}
	if tr.Recall(dh).PathUsedAt.IsZero() {
		t.Fatal("UsePath did not record use")
	}

	tr.mu.Lock()
	k.PathUsedAt = time.Time{}
	k.PathLearnedAt = time.Now().Add(-UnusedPathLingerLeaf - time.Minute)
	tr.mu.Unlock()
	if tr.UsePath(dh) {
		t.Fatal("expired unused path reported fresh")
	}
}
