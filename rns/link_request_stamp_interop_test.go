//go:build interop_python

package rns

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"testing"
)

// TestLinkRequestStampsInteropWithUpstreamRNS proves SPEC §6.1.1 in both
// directions against RNS 1.6.2, whose responders ignore a LINKREQUEST
// whose X25519 key is not a stamp at the destination's link cost:
//
//   - Go-built requests stamped at the destination's cost are accepted
//     by upstream Link.validate_request, and an unstamped control is
//     refused.
//
//   - Requests upstream builds (announced lr_cost 6, and none, which it
//     stamps at LR_COST 12.5) pass our LinkRequestStampValid.
//
//     LXMF_INTEROP_PYTHON=/path/to/venv/bin/python \
//     go test -tags interop_python ./rns/ -run LinkRequestStampsInterop
func TestLinkRequestStampsInteropWithUpstreamRNS(t *testing.T) {
	defer SetDefaultLinkCostForTesting(LRCost)() // these pin upstream\'s LR_COST
	python := os.Getenv("LXMF_INTEROP_PYTHON")
	if python == "" {
		t.Skip("set LXMF_INTEROP_PYTHON to a venv with rns==1.6.2")
	}
	responder, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	const app, aspect = "rnsgo_lr", "interop"
	destHash := DestinationHash(NameHash(FullName(app, aspect)), responder.Hash())

	type req struct {
		WireHex string `json:"wire_hex"`
		Expect  bool   `json:"expect"`
	}
	lm := NewLinkManager()
	mk := func(cost float64, sig *LinkSignalling) []byte {
		_, pkt, err := lm.StartLinkAsInitiatorStamped(context.Background(), destHash, sig, cost)
		if err != nil {
			t.Fatal(err)
		}
		w, err := pkt.Pack()
		if err != nil {
			t.Fatal(err)
		}
		return w
	}
	// An unstamped control that misses the default 12.5.
	var unstamped []byte
	for {
		w := mk(0, nil)
		p, _ := ParsePacket(w)
		r, _ := ParseLinkRequest(p)
		if !LinkRequestStampValid(r, destHash, LRCost) {
			unstamped = w
			break
		}
	}

	in, _ := json.Marshal(map[string]any{
		"responder_prv_hex": hex.EncodeToString(responder.PrivateKey()),
		"app":               app,
		"aspect":            aspect,
		"link_cost":         nil, // the 1.6.2 default: LR_COST 12.5
		"requests": []req{
			{hex.EncodeToString(mk(LRCost, nil)), true},
			{hex.EncodeToString(mk(LRCost, &LinkSignalling{MTU: ReticulumMTU, Mode: LinkModeAES256CBC})), true},
			{hex.EncodeToString(unstamped), false},
		},
	})
	cmd := exec.Command(python, "-I", "testdata/verify_link_request_upstream.py")
	cmd.Stdin = bytes.NewReader(in)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("upstream verifier: %v\n%s", err, out)
	}
	var res struct {
		Failures []string `json:"failures"`
		Upstream []struct {
			WireHex string  `json:"wire_hex"`
			Cost    float64 `json:"cost"`
		} `json:"upstream_requests"`
	}
	if err := json.Unmarshal(out, &res); err != nil {
		t.Fatalf("verifier output %q: %v", out, err)
	}
	for _, f := range res.Failures {
		t.Error(f)
	}
	if len(res.Upstream) != 2 {
		t.Fatalf("got %d upstream requests, want 2", len(res.Upstream))
	}
	for _, u := range res.Upstream {
		w, _ := hex.DecodeString(u.WireHex)
		p, err := ParsePacket(w)
		if err != nil {
			t.Fatal(err)
		}
		r, err := ParseLinkRequest(p)
		if err != nil {
			t.Fatal(err)
		}
		if !LinkRequestStampValid(r, destHash, u.Cost) {
			t.Errorf("upstream LINKREQUEST stamped at %v fails our check (value %v)", u.Cost, LinkRequestStampValue(r, destHash))
		}
	}
}
