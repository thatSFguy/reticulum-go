package lxmf

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"

	"golang.org/x/crypto/hkdf"

	"github.com/thatSFguy/reticulum-go/rns"
)

// SPEC §5.7 stamps: a 32-byte proof-of-work value. This file implements
// outbound generation in both flavors:
//
//   - Delivery stamps (§5.7.2) ground over the message_id, carried as
//     payload element [4] (§5.7.1) for recipients whose announce declares
//     a stamp_cost (§4.3 / §5.7.4).
//   - Propagation stamps ground over the transient_id and appended raw to
//     the wire body, for nodes that declare a stamp_cost in §5.8.5
//     element [7][0] / [5][0] (flows/send-propagated-lxmf.md step 5).
//
// Since LXMF 1.3.2 both are generated over the NON-expanded workblock —
// the 32-byte material itself, no HKDF inflation — and costs are
// fractional (§5.7.2). Receivers still accept the legacy expanded forms
// (3000 rounds for delivery, 1000 for propagation), which is how we
// validate inbound stamps from LXMF ≤ 1.3.1 senders; we no longer emit
// them. Inbound validation and tickets live in stamp_validate.go and
// ticket.go.
const (
	// StampSize is LXMessage.STAMP_SIZE — the stamp length in both
	// placements: payload element [4] for delivery stamps (§5.7.1) and the
	// raw suffix of a propagated body for propagation stamps.
	StampSize = 32

	// workblockExpandRounds is WORKBLOCK_EXPAND_ROUNDS_LEGACY: the
	// 3000-round (768 KiB) delivery workblock LXMF ≤ 1.3.1 ground over.
	// We only build it to validate such a sender's stamp.
	workblockExpandRounds = 3000

	// workblockRoundLen is the HKDF output length per expansion round.
	workblockRoundLen = 256

	// MaxPropagationStampCost caps the stamp_cost this implementation
	// will grind for. The cost comes from an announce field that any
	// stranger can set, so without a cap a hostile node announcing
	// cost=99 would pin every CPU for as long as it took.
	//
	// 24 clears LXMF 1.3.2's default PROPAGATION_COST of 22.5 (announced
	// as 23 in [5]) with a bit to spare. With the non-expanded workblock
	// each attempt is a single SHA-256 over 64 bytes, so a full grind at
	// 22.5 is ~6M hashes spread over every core — about a second.
	// Applications should still filter nodes above this at SELECTION time
	// so the refusal never costs a message.
	MaxPropagationStampCost = 24

	// MaxDeliveryStampCost is the same guard for §5.7.2 delivery stamps,
	// whose cost comes from the recipient's own announce app_data (§4.3)
	// — equally stranger-controlled, and with no equivalent of the
	// propagation path's escape: there is no alternative recipient to
	// select, so refusing costs the message. Past the cap Send fails
	// with ErrStampCostTooHigh rather than silently shipping unstamped,
	// since a recipient enforcing stamps would drop that message anyway
	// (§5.7.4). Per-Delivery override: Delivery.MaxStampCost.
	MaxDeliveryStampCost = 24
)

// ErrStampCostTooHigh is returned when a peer demands more proof-of-work
// than the local cap allows — MaxDeliveryStampCost for a recipient's
// announced stamp_cost, MaxPropagationStampCost for a propagation node's.
var ErrStampCostTooHigh = errors.New("stamp cost exceeds local limit")

// stampWorkblock builds the §5.7.2 workblock: `rounds` iterations of
// 256-byte HKDF-SHA256 output where round n uses ikm=material and
// salt=SHA256(material || msgpack(n)).
func stampWorkblock(material []byte, rounds int) ([]byte, error) {
	out := make([]byte, 0, rounds*workblockRoundLen)
	for n := 0; n < rounds; n++ {
		// Hash input: the salt must match upstream's
		// SHA256(material || umsgpack.packb(n)) exactly or every stamp
		// we generate and validate is wrong (SPEC §5.7.2). A Go `int`
		// already encodes compactly, so this is unchanged bytes — made
		// explicit so it stays that way.
		packedN, err := canonicalMarshal(n)
		if err != nil {
			return nil, fmt.Errorf("marshal round counter: %w", err)
		}
		salt := sha256.Sum256(append(append([]byte{}, material...), packedN...))
		r := hkdf.New(sha256.New, material, salt[:], nil)
		block := make([]byte, workblockRoundLen)
		if _, err := r.Read(block); err != nil {
			return nil, fmt.Errorf("HKDF expand round %d: %w", n, err)
		}
		out = append(out, block...)
	}
	return out, nil
}

// stampDigest is SHA256(workblock || stamp), the value both stamp_valid
// and stamp_value are defined over (§5.7.2).
func stampDigest(workblock, stamp []byte) []byte {
	h := sha256.New()
	h.Write(workblock)
	h.Write(stamp)
	return h.Sum(nil)
}

// GeneratePropagationStamp grinds a §5.7.2 propagation stamp over the
// transient_id, non-expanded, at the node's (possibly fractional) cost.
// cost <= 0 returns (nil, nil): no stamp required.
func GeneratePropagationStamp(transientID []byte, cost float64) ([]byte, error) {
	return generateStamp(transientID, cost, MaxPropagationStampCost)
}

// GenerateDeliveryStamp grinds a §5.7.2 delivery stamp over the 32-byte
// message_id, non-expanded — the value a recipient who announced a
// stamp_cost (§5.7.4) expects to find as payload element [4].
//
// The material is the message_id computed over the FOUR-element payload
// (SPEC §5.5), i.e. the same value the recipient re-derives after
// stripping the stamp. Grinding over the stamped payload's own id would
// be circular and produce a stamp no recipient can validate.
//
// cost <= 0 returns (nil, nil): no stamp required.
func GenerateDeliveryStamp(messageID []byte, cost float64) ([]byte, error) {
	return generateStamp(messageID, cost, MaxDeliveryStampCost)
}

// generateStamp is the search shared by both stamp flavors: a 32-byte
// value with SHA-256(material || stamp) under the §5.7.2 target for cost.
func generateStamp(material []byte, cost float64, maxCost int) ([]byte, error) {
	if !(cost > 0) {
		return nil, nil
	}
	if math.Ceil(cost) > float64(maxCost) {
		return nil, fmt.Errorf("%w: cost %v requested, local limit is %d",
			ErrStampCostTooHigh, cost, maxCost)
	}
	if len(material) == 0 {
		return nil, errors.New("stamp material is empty")
	}
	return rns.GenerateStamp(context.Background(), material, StampSize, cost)
}
