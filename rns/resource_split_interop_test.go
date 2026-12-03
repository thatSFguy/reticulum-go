package rns

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// SPEC §10.4 / §10.11 split-resource interop against bytes captured
// from real upstream RNS transfers (testdata/gen_resource_split_upstream.py,
// rns==1.6.2). A Go-only round trip cannot catch the bug these guard:
// both of our ends agreed that `d` is the segment's size, while upstream
// advertises the WHOLE transfer's size on every segment — so every
// upstream split resource was refused at its first advertisement.

type splitSegmentFixture struct {
	AdvHex   string   `json:"adv_hex"`
	I        int      `json:"i"`
	L        int      `json:"l"`
	F        int      `json:"f"`
	D        int      `json:"d"`
	T        int      `json:"t"`
	N        int      `json:"n"`
	HHex     string   `json:"h_hex"`
	OHex     string   `json:"o_hex"`
	PartsHex []string `json:"parts_hex"`
	PrfHex   string   `json:"prf_hex"`
}

type splitFixture struct {
	RNSVersion       string `json:"rns_version_at_generation"`
	MaxEfficientSize int    `json:"max_efficient_size"`
	Full             struct {
		TotalSize int                   `json:"total_size"`
		Segments  []splitSegmentFixture `json:"segments"`
	} `json:"full"`
	Small struct {
		PatchedMES int                   `json:"patched_max_efficient_size"`
		LinkKeyHex string                `json:"link_key_hex"`
		PayloadHex string                `json:"payload_hex"`
		Segments   []splitSegmentFixture `json:"segments"`
	} `json:"small"`
}

func loadSplitFixture(t *testing.T) *splitFixture {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "resource_split_upstream.json"))
	if err != nil {
		t.Fatalf("read fixture: %v (regenerate with testdata/gen_resource_split_upstream.py)", err)
	}
	var f splitFixture
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatalf("decode fixture: %v", err)
	}
	if f.MaxEfficientSize != MaxEfficientSize {
		t.Fatalf("fixture MAX_EFFICIENT_SIZE=%d, ours %d — regenerate or re-check §10.11", f.MaxEfficientSize, MaxEfficientSize)
	}
	return &f
}

// Every segment of a real, full-size upstream split resource must parse,
// and must carry the TOTAL size as `d` with the split flag set — on the
// last segment too (verify_resource_wire.py expects f=0x05).
func TestUpstreamSplitAdvertisementsParse(t *testing.T) {
	f := loadSplitFixture(t)
	segs := f.Full.Segments
	if len(segs) != 3 {
		t.Fatalf("fixture has %d segments, want 3", len(segs))
	}
	for _, s := range segs {
		adv, err := ParseResourceAdv(mustHex(t, s.AdvHex))
		if err != nil {
			t.Fatalf("segment %d/%d: upstream advertisement refused: %v", s.I, s.L, err)
		}
		if adv.DataSize != f.Full.TotalSize {
			t.Errorf("segment %d: d=%d, want the total %d", s.I, adv.DataSize, f.Full.TotalSize)
		}
		if adv.SegmentIndex != s.I || adv.TotalSegments != 3 {
			t.Errorf("segment %d: i/l = %d/%d", s.I, adv.SegmentIndex, adv.TotalSegments)
		}
		if adv.Flags != int(ResourceFlagEncrypted|ResourceFlagSplit) {
			t.Errorf("segment %d: f=0x%02x, want 0x05 (e|s)", s.I, adv.Flags)
		}
		if !bytes.Equal(adv.OriginalHash, mustHex(t, segs[0].HHex)) {
			t.Errorf("segment %d: o is not segment 1's h", s.I)
		}
	}
}

// The old parser capped `d` at one segment, which is exactly what
// refused upstream's first segment. Keep that bound from coming back:
// an upstream-shaped segment-1 advertisement with `d` past one segment
// must parse.
func TestSplitAdvTotalDataSizeIsNotCappedAtOneSegment(t *testing.T) {
	adv := &ResourceAdvertisement{
		TransferSize: 1000, DataSize: 3*MaxEfficientSize - 10, NumParts: 3,
		Hash:         bytes.Repeat([]byte{0x01}, 32),
		RandomHash:   bytes.Repeat([]byte{0x02}, ResourceRandomHashSize),
		OriginalHash: bytes.Repeat([]byte{0x01}, 32),
		SegmentIndex: 1, TotalSegments: 3,
		Flags:   int(ResourceFlagEncrypted | ResourceFlagSplit),
		Hashmap: bytes.Repeat([]byte{0x03}, 3*ResourceMapHashLen),
	}
	packed, err := PackResourceAdv(adv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseResourceAdv(packed); err != nil {
		t.Fatalf("l=3 advertisement with a 3-segment total refused: %v", err)
	}
	// `d` is still bounded — by what `l` segments can carry.
	adv.DataSize = 3*MaxAcceptedSegmentDataSize + 1
	packed, err = PackResourceAdv(adv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseResourceAdv(packed); err == nil {
		t.Error("accepted a `d` larger than l segments can carry")
	}
	// And a single-segment resource keeps its historical bound.
	adv.SegmentIndex, adv.TotalSegments = 1, 1
	adv.DataSize = MaxAcceptedResourceSize + 1
	packed, err = PackResourceAdv(adv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseResourceAdv(packed); err == nil {
		t.Error("accepted a single-segment `d` past MaxAcceptedResourceSize")
	}
}

// End to end over upstream's own bytes: feed each segment's advertisement
// and raw RESOURCE parts, captured from a real upstream transfer, into our
// receiver on a link keyed as upstream's was. Every segment must assemble
// — including the compressed one, whose decompression bound can no longer
// be `d` — our PRF must equal the one the upstream receiver sent, and the
// reassembled body must reach the link callback exactly once, whole.
//
// The fixture comes from a transfer with MAX_EFFICIENT_SIZE patched down
// (see the generator) so it stays small; our receiver does not know the
// sender's boundary and does not need to.
func TestReceiveUpstreamSplitResource(t *testing.T) {
	f := loadSplitFixture(t)
	key := mustHex(t, f.Small.LinkKeyHex)
	payload := mustHex(t, f.Small.PayloadHex)
	if len(key) != 64 {
		t.Fatalf("link key is %d bytes, want 64", len(key))
	}

	link, tp, iface := makeActiveTestLink(t)
	link.Signing = key[:32]
	link.Encryption = key[32:]

	var (
		mu         sync.Mutex
		deliveries [][]byte
	)
	delivered := make(chan struct{}, 4)
	link.OnInboundData = func(body []byte) {
		mu.Lock()
		deliveries = append(deliveries, append([]byte(nil), body...))
		mu.Unlock()
		delivered <- struct{}{}
	}

	sawCompressed := false
	for _, s := range f.Small.Segments {
		adv, err := ParseResourceAdv(mustHex(t, s.AdvHex))
		if err != nil {
			t.Fatalf("segment %d: %v", s.I, err)
		}
		if adv.DataSize != len(payload) {
			t.Fatalf("segment %d: fixture d=%d, payload %d — fixture is not upstream-shaped", s.I, adv.DataSize, len(payload))
		}
		if adv.HasFlag(ResourceFlagCompressed) {
			sawCompressed = true
		}
		before := len(iface.Snapshot())
		tp.handleResourceAdv(link, mustHex(t, s.AdvHex))
		rr := tp.linkManager.lookupResourceReceiver(link.ID, adv.Hash)
		if rr == nil {
			t.Fatalf("segment %d/%d: advertisement opened no receiver (refused?)", s.I, s.L)
		}
		for _, ph := range s.PartsHex {
			rr.HandlePart(mustHex(t, ph))
		}
		select {
		case <-rr.done:
		case <-time.After(5 * time.Second):
			t.Fatalf("segment %d: receiver did not finish", s.I)
		}
		if st := ResourceState(rr.state.Load()); st != ResourceStateComplete {
			t.Fatalf("segment %d: receiver state %s, want complete", s.I, st)
		}

		wantPrf := mustHex(t, s.PrfHex)
		var gotPrf []byte
		for _, raw := range iface.Snapshot()[before:] {
			pkt, err := ParsePacket(raw)
			if err == nil && pkt.PacketType == PacketProof && pkt.Context == ContextResourcePRF {
				gotPrf = pkt.Data
			}
		}
		if !bytes.Equal(gotPrf, wantPrf) {
			t.Errorf("segment %d: PRF\n got %x\nwant %x (upstream receiver's)", s.I, gotPrf, wantPrf)
		}
		if s.I < s.L {
			// A segment is not a deliverable body (§10.11).
			select {
			case <-delivered:
				t.Fatalf("segment %d of %d delivered on its own", s.I, s.L)
			case <-time.After(50 * time.Millisecond):
			}
		}
	}
	if !sawCompressed {
		t.Fatal("fixture has no compressed segment — the per-segment decompression bound is untested")
	}

	select {
	case <-delivered:
	case <-time.After(5 * time.Second):
		t.Fatal("reassembled body never delivered")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(deliveries) != 1 {
		t.Fatalf("%d deliveries, want 1", len(deliveries))
	}
	if !bytes.Equal(deliveries[0], payload) {
		got := sha256.Sum256(deliveries[0])
		want := sha256.Sum256(payload)
		t.Errorf("reassembled %d bytes (sha256 %s), want %d (sha256 %s)",
			len(deliveries[0]), hex.EncodeToString(got[:8]), len(payload), hex.EncodeToString(want[:8]))
	}
	if tp.segments.pending() != 0 {
		t.Error("completed assembly was not released")
	}
}

// Our split sender must advertise what upstream does: `d` = the whole
// body on EVERY segment, and the split flag on every segment, the last
// included (SPEC §10.4; the upstream values are in the fixture above).
func TestSegmentSenderAdvertisesTotalSizeAndSplitFlag(t *testing.T) {
	link, tp, _ := makeActiveTestLink(t)
	const total = 3000
	body := bytes.Repeat([]byte{0x5C}, total)
	first, err := newSegmentSender(tp, link, body[:1500], nil, 1, 2, nil, total, 0)
	if err != nil {
		t.Fatal(err)
	}
	last, err := newSegmentSender(tp, link, body[1500:], nil, 2, 2, first.ResourceHash(), total, ResourceFlagApp)
	if err != nil {
		t.Fatal(err)
	}
	for i, rs := range []*ResourceSender{first, last} {
		adv, err := rs.ParseAdvertisement()
		if err != nil {
			t.Fatal(err)
		}
		if adv.DataSize != total {
			t.Errorf("segment %d: d=%d, want the total %d", i+1, adv.DataSize, total)
		}
		if !adv.HasFlag(ResourceFlagSplit) || !adv.HasFlag(ResourceFlagEncrypted) {
			t.Errorf("segment %d: f=0x%02x, want e|s set", i+1, adv.Flags)
		}
		if !bytes.Equal(adv.OriginalHash, first.ResourceHash()) {
			t.Errorf("segment %d: o is not segment 1's h", i+1)
		}
	}
	adv, _ := last.ParseAdvertisement()
	if adv.Flags != int(ResourceFlagEncrypted|ResourceFlagSplit|ResourceFlagApp) {
		t.Errorf("last segment with app flag: f=0x%02x, want 0x45", adv.Flags)
	}
	// A single-segment resource is not split.
	single, err := NewResourceSender(tp, link, body, nil, noopLogger{})
	if err != nil {
		t.Fatal(err)
	}
	if adv, _ := single.ParseAdvertisement(); adv.Flags != int(ResourceFlagEncrypted) || adv.DataSize != total {
		t.Errorf("single segment: f=0x%02x d=%d, want 0x01 / %d", adv.Flags, adv.DataSize, total)
	}
}

// The assembler is the only place a split resource's total length can be
// checked end to end: every segment passes its own hash, so a sender
// whose segments do not add up to the advertised `d` is caught here.
func TestSegmentAssemblyChecksTotalAgainstD(t *testing.T) {
	s := newSegmentAssembler()
	link := bytes.Repeat([]byte{0x0D}, IdentityHashLen)
	orig := bytes.Repeat([]byte{0xD0}, 32)
	now := time.Now()
	adv := func(i, d int) *ResourceAdvertisement {
		return &ResourceAdvertisement{OriginalHash: orig, SegmentIndex: i, TotalSegments: 2, DataSize: d}
	}
	if _, err := s.add(link, adv(1, 6), []byte("abc"), now); err != nil {
		t.Fatal(err)
	}
	if whole, err := s.add(link, adv(2, 6), []byte("de"), now); err == nil {
		t.Errorf("assembled %q (5 bytes) against d=6", whole)
	}
	if s.pending() != 0 {
		t.Error("the inconsistent assembly was not discarded")
	}

	// `d` changing between segments is refused like `l` changing.
	if _, err := s.add(link, adv(1, 6), []byte("abc"), now); err != nil {
		t.Fatal(err)
	}
	if _, err := s.add(link, adv(2, 9), []byte("def"), now); err == nil {
		t.Error("accepted a d that changed mid-transfer")
	}

	// And the honest case completes.
	if _, err := s.add(link, adv(1, 6), []byte("abc"), now); err != nil {
		t.Fatal(err)
	}
	whole, err := s.add(link, adv(2, 6), []byte("def"), now)
	if err != nil || string(whole) != "abcdef" {
		t.Errorf("honest transfer = (%q, %v), want abcdef", whole, err)
	}
}
