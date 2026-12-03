package rns

import (
	"bytes"
	"testing"
)

// unstampedAnnounce builds a validly signed announce with no SPEC §4.7
// trailer, as an RNS ≤ 1.5.7 node emits.
func unstampedAnnounce(t *testing.T, appData []byte) *Packet {
	t.Helper()
	id, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	nameHash := NameHash("lxmf.delivery")
	destHash := DestinationHash(nameHash, id.Hash())
	rh := []byte{9, 9, 9, 9, 9, 0, 0, 0, 0, 0}
	sig := id.Sign(buildAnnounceSignedData(destHash, id.PublicKey(), nameHash, rh, nil, appData))
	body := append(append(append(append(append([]byte{}, id.PublicKey()...), nameHash...), rh...), sig...), appData...)
	return &Packet{HeaderType: HeaderType1, TransportType: BroadcastTransport, DestinationType: DestinationSingle,
		PacketType: PacketAnnounce, DestHash: destHash, Context: ContextNone, Data: body}
}

func TestCheckStampStripsTrailer(t *testing.T) {
	id, _ := NewIdentity()
	app := []byte{0x92, 0xc4, 0x01, 'x', 0xc0}
	lc := 3.25
	pkt, err := BuildAnnounceWithOptions(id, "lxmf.delivery", app, nil, ContextNone, AnnounceOptions{LinkCost: &lc})
	if err != nil {
		t.Fatal(err)
	}
	// The trailer ends with the cost, fraction byte first (SPEC §4.7).
	if tail := pkt.Data[len(pkt.Data)-2:]; !bytes.Equal(tail, []byte{0x40, 0x03}) {
		t.Fatalf("lr_cost bytes %x, want 40 03", tail)
	}
	a, _ := ParseAnnounce(pkt)
	if st := a.CheckStamp(announceStampRequired); st != AnnounceStampValid {
		t.Fatalf("CheckStamp = %s", st)
	}
	if !bytes.Equal(a.AppData, app) || a.LinkCost == nil || *a.LinkCost != 3.25 {
		t.Fatalf("after strip: app_data %x link cost %v", a.AppData, a.LinkCost)
	}
	if err := a.Verify(); err != nil {
		t.Fatalf("Verify after stripping: %v", err)
	}

	// Only the trailer: app_data becomes nil, as upstream's None.
	pkt, _ = BuildAnnounce(id, "lxmf.delivery", nil, nil)
	a, _ = ParseAnnounce(pkt)
	if a.CheckStamp(announceStampRequired) != AnnounceStampValid || a.AppData != nil {
		t.Fatalf("trailer-only announce: app_data %x", a.AppData)
	}
	if name := LXMFDisplayNameFromAnnounce(a); name != nil {
		t.Fatalf("trailer-only announce decoded a display name %q", name)
	}
}

func TestCheckStampRecognitionRules(t *testing.T) {
	id, _ := NewIdentity()
	pkt, _ := BuildAnnounce(id, "lxmf.delivery", []byte{0x90}, nil)
	for name, mut := range map[string]func(d []byte){
		"wrong marker":    func(d []byte) { d[len(d)-AnnounceExtLen] = 0xC2 },
		"reserved bit":    func(d []byte) { d[len(d)-1] |= 0x80 },
		"cost over cap":   func(d []byte) { d[len(d)-1] = 101 },
		"corrupted stamp": func(d []byte) { d[len(d)-3] ^= 0xFF },
		"short app_data":  nil,
	} {
		t.Run(name, func(t *testing.T) {
			p := *pkt
			p.Data = append([]byte(nil), pkt.Data...)
			if mut == nil {
				p = *unstampedAnnounce(t, []byte{1, 2, 3})
			} else {
				mut(p.Data)
			}
			a, _ := ParseAnnounce(&p)
			st := a.CheckStamp(announceStampRequired)
			want := AnnounceStampNone
			if name == "corrupted stamp" {
				// Could in principle still clear a cost-6 target;
				// it only has to stop being Valid at a real cost.
				st = a.CheckStamp(60)
				want = AnnounceStampInsufficient
			}
			if st != want {
				t.Fatalf("CheckStamp = %s, want %s", st, want)
			}
			if !bytes.Equal(a.AppData, a.signedData()) || a.LinkCost != nil {
				t.Fatal("a rejected trailer was stripped")
			}
		})
	}
}

func TestTransportEnforcesAnnounceStamps(t *testing.T) {
	tr := NewTransport(nil)

	pkt := unstampedAnnounce(t, []byte{0x90})
	tr.handleAnnounce(pkt)
	if tr.Recall(pkt.DestHash) != nil {
		t.Fatal("unstamped announce accepted under default enforcement (SPEC §4.7, RNS 1.6.2)")
	}

	id, _ := NewIdentity()
	good, _ := BuildAnnounce(id, "lxmf.delivery", []byte{0x90}, nil)
	tr.handleAnnounce(good)
	k := tr.Recall(good.DestHash)
	if k == nil {
		t.Fatal("stamped announce dropped")
	}
	if !bytes.Equal(k.AppData, []byte{0x90}) || k.LinkCost == nil || *k.LinkCost != defaultLinkCost() {
		t.Fatalf("known: app_data %x link cost %v", k.AppData, k.LinkCost)
	}

	// Enforcement off: accepted, app_data verbatim (RNS 1.6.1 behaviour).
	tr.SetAnnounceStampEnforcement(false, 0)
	tr.handleAnnounce(pkt)
	if k := tr.Recall(pkt.DestHash); k == nil || k.LinkCost != nil {
		t.Fatal("unstamped announce not accepted with enforcement off")
	}

	// A higher required value rejects our cheap test stamps.
	tr2 := NewTransport(nil)
	tr2.SetAnnounceStampEnforcement(true, 60)
	id2, _ := NewIdentity()
	p2, _ := BuildAnnounce(id2, "lxmf.delivery", nil, nil)
	tr2.handleAnnounce(p2)
	if tr2.Recall(p2.DestHash) != nil {
		t.Fatal("announce below the configured destination cost accepted")
	}
}

func TestRestoreStripsLegacyTrailer(t *testing.T) {
	id, _ := NewIdentity()
	pkt, _ := BuildAnnounce(id, "lxmf.delivery", []byte{0x91, 0x01}, nil)
	a, _ := ParseAnnounce(pkt)
	tr := NewTransport(nil)
	tr.Restore(&KnownIdentity{DestHash: a.DestHash, PublicKey: a.PublicKey, NameHash: a.NameHash, AppData: a.AppData})
	k := tr.Recall(a.DestHash)
	if k == nil || !bytes.Equal(k.AppData, []byte{0x91, 0x01}) || k.LinkCost == nil {
		t.Fatalf("restored entry: %+v", k)
	}
}

func TestDestinationStampStoreRoundTrip(t *testing.T) {
	dir := t.TempDir()
	SetDestinationStampStore(FileDestinationStampStore{Dir: dir})
	defer SetDestinationStampStore(nil)
	id, _ := NewIdentity()
	s1, err := DestinationStamp(t.Context(), id, "lxmf.delivery")
	if err != nil {
		t.Fatal(err)
	}
	// A fresh process: drop the memory cache, keep the store.
	restore := SetAnnounceStampDifficultyForTesting(announceStampValue, announceStampRequired)
	defer restore()
	s2, err := DestinationStamp(t.Context(), id, "lxmf.delivery")
	if err != nil || !bytes.Equal(s1, s2) {
		t.Fatalf("stored stamp not reused: %x vs %x (%v)", s1, s2, err)
	}
}
