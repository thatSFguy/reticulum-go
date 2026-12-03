package lxmf

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/thatSFguy/reticulum-go/rns"
)

// lxmf13Fixture is testdata/lxmf13_upstream.json, produced by upstream
// LXMF 1.3.2 itself (gen_lxmf13_upstream.py).
type lxmf13Fixture struct {
	LXMFVersion string `json:"lxmf_version"`
	PNDefault   struct {
		AppDataHex string `json:"app_data_hex"`
	} `json:"pn_default"`
	PNFractional struct {
		AppDataHex string `json:"app_data_hex"`
	} `json:"pn_fractional"`
	PNLegacy7 struct {
		AppDataHex string `json:"app_data_hex"`
	} `json:"pn_legacy7"`
	DeliveryNoCost struct {
		AppDataHex string `json:"app_data_hex"`
	} `json:"delivery_no_cost"`
	DeliveryCost85 struct {
		AppDataHex string `json:"app_data_hex"`
	} `json:"delivery_cost_8_5"`
	StampedMessage struct {
		PackedHex    string `json:"packed_hex"`
		SenderPubHex string `json:"sender_pub_hex"`
		MessageIDHex string `json:"message_id_hex"`
		Cost         int    `json:"cost"`
	} `json:"stamped_message"`
	PropagationStamp struct {
		TransientIDHex string  `json:"transient_id_hex"`
		StampHex       string  `json:"stamp_hex"`
		Cost           float64 `json:"cost"`
	} `json:"propagation_stamp"`
}

func loadLXMF13(t *testing.T) lxmf13Fixture {
	t.Helper()
	raw, err := os.ReadFile("testdata/lxmf13_upstream.json")
	if err != nil {
		t.Fatal(err)
	}
	var f lxmf13Fixture
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// SPEC §5.8.5: LXMF 1.3 nodes announce 8 elements with the fractional
// costs in [7]. A reader insisting on 7 rejects every one of them.
func TestParseUpstreamLXMF13PropagationAnnounce(t *testing.T) {
	f := loadLXMF13(t)
	trailer := append([]byte{0xC1, 0x00}, make([]byte, 16)...)
	for _, c := range []struct {
		name                string
		hex                 string
		cost, flex, peering float64
		ceil                [3]int
	}{
		{"default 1.3.2 costs", f.PNDefault.AppDataHex, 22.5, 3.0, 23.2, [3]int{23, 3, 24}},
		{"fractional costs", f.PNFractional.AppDataHex, 17.75, 2.5, 20.25, [3]int{18, 3, 21}},
		// LXMF ≤ 1.2: only [5], whole numbers.
		{"7-element legacy", f.PNLegacy7.AppDataHex, 18, 3, 21, [3]int{18, 3, 21}},
	} {
		t.Run(c.name, func(t *testing.T) {
			ad := mustHex(t, c.hex)
			for _, in := range [][]byte{ad, append(append([]byte(nil), ad...), trailer...)} {
				info, err := ParsePropagationNodeAppData(in)
				if err != nil {
					t.Fatalf("parse: %v", err)
				}
				if info.ExactStampCost != c.cost || info.ExactStampCostFlex != c.flex || info.ExactPeeringCost != c.peering {
					t.Errorf("exact costs %v/%v/%v, want %v/%v/%v", info.ExactStampCost, info.ExactStampCostFlex, info.ExactPeeringCost, c.cost, c.flex, c.peering)
				}
				if got := [3]int{info.StampCost, info.StampCostFlex, info.PeeringCost}; got != c.ceil {
					t.Errorf("whole-bit costs %v, want %v", got, c.ceil)
				}
				if !info.Enabled || info.PerTransferLimitKB != 256 || info.PerSyncLimitKB != 10240 {
					t.Errorf("node state %+v", info)
				}
			}
		})
	}
	// The default node fits under our grind cap.
	info, _ := ParsePropagationNodeAppData(mustHex(t, f.PNDefault.AppDataHex))
	if info.StampCost > MaxPropagationStampCost {
		t.Errorf("LXMF 1.3.2's default propagation cost %d exceeds MaxPropagationStampCost %d", info.StampCost, MaxPropagationStampCost)
	}
}

// SPEC §4.3: our encoder emits exactly upstream's 4-element announce.
func TestDeliveryAppDataMatchesUpstreamLXMF13(t *testing.T) {
	f := loadLXMF13(t)
	got, _ := rns.EncodeLXMFAppDataCost([]byte("Reticulum5"), 0)
	if want := f.DeliveryNoCost.AppDataHex; hex.EncodeToString(got) != want {
		t.Errorf("no cost:\n got %x\nwant %s", got, want)
	}
	got, _ = rns.EncodeLXMFAppDataCost([]byte("Reticulum5"), 8.5)
	if want := f.DeliveryCost85.AppDataHex; hex.EncodeToString(got) != want {
		t.Errorf("cost 8.5:\n got %x\nwant %s", got, want)
	}
	if c, err := rns.DecodeLXMFAppDataStampCostExact(mustHex(t, f.DeliveryCost85.AppDataHex)); err != nil || c != 8.5 {
		t.Errorf("decoded cost %v (%v), want 8.5", c, err)
	}
}

// SPEC §5.7.2: LXMF 1.3.2 grinds delivery stamps over the bare
// message_id. Before this change we checked only the 3000-round
// expansion, so every honest 1.3.2 stamp failed — and under
// EnforceStamps every 1.3.2 message was dropped.
func TestValidateUpstreamLXMF13DeliveryStamp(t *testing.T) {
	f := loadLXMF13(t)
	sm := f.StampedMessage
	m, err := ParseDirectBody(mustHex(t, sm.PackedHex))
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Verify(mustHex(t, sm.SenderPubHex)[32:]); err != nil {
		t.Fatalf("signature: %v", err)
	}
	if !bytes.Equal(m.MessageID(), mustHex(t, sm.MessageIDHex)) {
		t.Fatal("message_id differs from upstream's")
	}
	if v, err := m.ValidateStamp(sm.Cost); err != nil || v < sm.Cost {
		t.Fatalf("upstream 1.3.2 stamp rejected: value %d, %v", v, err)
	}

	// And through the Delivery policy, without spending the budget.
	d := &Delivery{InboundStampCost: sm.Cost, EnforceStamps: true, stampFailures: &stampBudget{}}
	if !d.checkInboundStamp(m) || !m.StampValid {
		t.Fatal("Delivery dropped an upstream 1.3.2 stamped message")
	}
}

func TestValidateUpstreamLXMF13PropagationStamp(t *testing.T) {
	ps := loadLXMF13(t).PropagationStamp
	if !rns.StampValid(mustHex(t, ps.TransientIDHex), mustHex(t, ps.StampHex), ps.Cost) {
		t.Fatal("upstream's non-expanded propagation stamp fails our check")
	}
}
