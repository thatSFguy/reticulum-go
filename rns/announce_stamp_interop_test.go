//go:build interop_python

package rns

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"testing"
)

// TestStampedAnnounceValidatesInUpstreamRNS hands Go-built announces to
// upstream RNS.Identity.validate_announce with RNS 1.6.2's defaults, under
// which a node drops any announce whose SPEC §4.7 stamp is missing or below
// DESTINATION_COST. It is the only admissible proof that our announces get
// through (cardinal rule 3): a Go round-trip agrees with itself.
//
//	LXMF_INTEROP_PYTHON=/path/to/venv/bin/python \
//	  go test -tags interop_python ./rns/ -run StampedAnnounceValidatesInUpstream
//
// The venv needs rns==1.6.2. Real stamps take seconds each.
func TestStampedAnnounceValidatesInUpstreamRNS(t *testing.T) {
	python := os.Getenv("LXMF_INTEROP_PYTHON")
	if python == "" {
		t.Skip("set LXMF_INTEROP_PYTHON to a venv with rns==1.6.2")
	}
	type tc struct {
		WireHex     string  `json:"wire_hex"`
		DestHashHex string  `json:"dest_hash_hex"`
		AppDataHex  string  `json:"app_data_hex"`
		LinkCost    float64 `json:"link_cost"`
		Expect      any     `json:"expect"`
	}
	build := func(appData, ratchet []byte, linkCost *float64, expect any) tc {
		id, err := NewIdentity()
		if err != nil {
			t.Fatal(err)
		}
		pkt, err := BuildAnnounceWithOptions(id, "lxmf.delivery", appData, ratchet, ContextNone, AnnounceOptions{LinkCost: linkCost})
		if err != nil {
			t.Fatal(err)
		}
		wire, err := pkt.Pack()
		if err != nil {
			t.Fatal(err)
		}
		return tc{hex.EncodeToString(wire), hex.EncodeToString(pkt.DestHash), hex.EncodeToString(appData), announceLinkCost(linkCost), expect}
	}

	var cases []tc
	func() {
		defer SetAnnounceStampDifficultyForTesting(DestinationValue, DestinationCost)()
		lxmfCost := 3.25
		cases = append(cases,
			build([]byte{0x94, 0xc4, 0x02, 'G', 'o', 0xc0, 0x91, 0x00, 0xc0}, nil, &lxmfCost, true),
			build(nil, bytes.Repeat([]byte{0x42}, 32), nil, true),
		)
	}()
	// Controls: a stamp below DESTINATION_COST, and no trailer at all.
	func() {
		defer SetAnnounceStampDifficultyForTesting(8, 8)()
		cases = append(cases, build([]byte{0x90}, nil, nil, "invalid_stamp"))
	}()
	{
		// A pre-1.6 announce: validly signed, no trailer.
		id, _ := NewIdentity()
		nameHash := NameHash("lxmf.delivery")
		destHash := DestinationHash(nameHash, id.Hash())
		rh := []byte{1, 2, 3, 4, 5, 0, 0, 0, 0, 0}
		ts := BigEndianUint40(uint64(1_800_000_000))
		copy(rh[5:], ts[:])
		app := []byte{0x90}
		sig := id.Sign(buildAnnounceSignedData(destHash, id.PublicKey(), nameHash, rh, nil, app))
		body := append(append(append(append(append([]byte{}, id.PublicKey()...), nameHash...), rh...), sig...), app...)
		pkt := &Packet{HeaderType: HeaderType1, TransportType: BroadcastTransport, DestinationType: DestinationSingle,
			PacketType: PacketAnnounce, DestHash: destHash, Context: ContextNone, Data: body}
		wire, err := pkt.Pack()
		if err != nil {
			t.Fatal(err)
		}
		cases = append(cases, tc{hex.EncodeToString(wire), hex.EncodeToString(destHash), "90", 0, "no_stamp"})
	}

	in, _ := json.Marshal(cases)
	cmd := exec.Command(python, "-I", "testdata/verify_announce_upstream.py")
	cmd.Stdin = bytes.NewReader(in)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("upstream verifier: %v\n%s", err, out)
	}
	var failures []string
	if err := json.Unmarshal(out, &failures); err != nil {
		t.Fatalf("verifier output %q: %v", out, err)
	}
	for _, f := range failures {
		t.Error(f)
	}
}
