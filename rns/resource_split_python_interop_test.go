//go:build interop_python

package rns

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestUpstreamReceivesGoSplitResource is the send-side half of the
// SPEC §10.4 / §10.11 split-resource fix, proven against upstream rather
// than against ourselves: our segment senders build a 3-segment
// resource carrying the application flag, and a REAL upstream receiver
// Link (testdata/upstream_receive_split.py) must accept every segment,
// read `d` as the whole transfer's size, see the split and app flags,
// prove each segment with the PRF we expect, and reassemble the body.
//
// Segments are kept to a few parts each so the script can push them
// without emulating the sender's REQ loop; that is also why the boundary
// is not MaxEfficientSize — an upstream receiver never consults it.
//
// Run with:
//
//	LXMF_INTEROP_PYTHON=/path/to/venv/bin/python \
//	  go test -tags interop_python ./rns/ -run UpstreamReceivesGoSplitResource
//
// Skipped (not failed) when no interpreter is configured.
func TestUpstreamReceivesGoSplitResource(t *testing.T) {
	python := os.Getenv("LXMF_INTEROP_PYTHON")
	if python == "" {
		t.Skip("set LXMF_INTEROP_PYTHON to a venv with rns==1.6.2")
	}

	link, tp, _ := makeActiveTestLink(t)
	key := make([]byte, 64)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	link.Signing, link.Encryption = key[:32], key[32:]

	body := make([]byte, 1500+1500+700)
	if _, err := rand.Read(body); err != nil {
		t.Fatal(err)
	}
	bounds := [][2]int{{0, 1500}, {1500, 3000}, {3000, 3700}}

	type segIn struct {
		AdvHex   string   `json:"adv_hex"`
		PartsHex []string `json:"parts_hex"`
	}
	var (
		segs     []segIn
		proofs   [][]byte
		original []byte
	)
	for i, b := range bounds {
		rs, err := newSegmentSender(tp, link, body[b[0]:b[1]], nil, i+1, len(bounds), original, len(body), ResourceFlagApp)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			original = rs.ResourceHash()
		}
		if len(rs.parts) > WindowDefault {
			t.Fatalf("segment %d has %d parts; the script pushes at most WINDOW=%d", i+1, len(rs.parts), WindowDefault)
		}
		s := segIn{AdvHex: hex.EncodeToString(rs.advBody)}
		for _, p := range rs.parts {
			s.PartsHex = append(s.PartsHex, hex.EncodeToString(p))
		}
		segs = append(segs, s)
		proofs = append(proofs, append(rs.ResourceHash(), rs.ExpectedProof()...))
	}

	in, err := json.Marshal(map[string]any{"key_hex": hex.EncodeToString(key), "segments": segs})
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(python, "-I", filepath.Join("testdata", "upstream_receive_split.py"))
	cmd.Stdin = bytes.NewReader(in)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	raw, err := cmd.Output()
	if err != nil || len(bytes.TrimSpace(raw)) == 0 {
		t.Fatalf("upstream script: %v\nstdout=%s\nstderr=%s", err, raw, stderr.String())
	}
	var out struct {
		RNSVersion string `json:"rns_version"`
		Segments   []struct {
			Accepted      bool   `json:"accepted"`
			Status        int    `json:"status"`
			AppFlag       bool   `json:"app_flag"`
			Split         bool   `json:"split"`
			TotalSize     int    `json:"total_size"`
			SegmentIndex  int    `json:"segment_index"`
			TotalSegments int    `json:"total_segments"`
			PrfHex        string `json:"prf_hex"`
		} `json:"segments"`
		FinalStatus *int   `json:"final_status"`
		FinalSHA256 string `json:"final_sha256"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("decode script output: %v\n%s", err, raw)
	}
	t.Logf("upstream RNS %s", out.RNSVersion)

	const upstreamComplete = 0x06 // RNS.Resource.COMPLETE
	if len(out.Segments) != len(bounds) {
		t.Fatalf("upstream processed %d segments, want %d: %+v", len(out.Segments), len(bounds), out.Segments)
	}
	for i, s := range out.Segments {
		if !s.Accepted {
			t.Fatalf("segment %d: upstream did not accept the advertisement", i+1)
		}
		if s.Status != upstreamComplete {
			t.Errorf("segment %d: upstream status 0x%02x, want COMPLETE", i+1, s.Status)
		}
		if !s.AppFlag {
			t.Errorf("segment %d: upstream sees app_flag False", i+1)
		}
		if !s.Split {
			t.Errorf("segment %d: upstream sees split False", i+1)
		}
		if s.TotalSize != len(body) {
			t.Errorf("segment %d: upstream total_size=%d, want %d (the whole body)", i+1, s.TotalSize, len(body))
		}
		if s.SegmentIndex != i+1 || s.TotalSegments != len(bounds) {
			t.Errorf("segment %d: upstream i/l = %d/%d", i+1, s.SegmentIndex, s.TotalSegments)
		}
		if got := mustHex(t, s.PrfHex); !bytes.Equal(got, proofs[i]) {
			t.Errorf("segment %d: upstream PRF %x, want %x", i+1, got, proofs[i])
		}
	}
	if out.FinalStatus == nil || *out.FinalStatus != upstreamComplete {
		t.Fatalf("upstream never concluded the whole resource (status %v)", out.FinalStatus)
	}
	want := sha256.Sum256(body)
	if out.FinalSHA256 != hex.EncodeToString(want[:]) {
		t.Errorf("upstream reassembled a different body: sha256 %s, want %x", out.FinalSHA256, want)
	}
}
