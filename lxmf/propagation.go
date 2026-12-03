package lxmf

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/vmihailenco/msgpack/v5"

	"github.com/thatSFguy/reticulum-go/rns"
)

// This file implements the SENDER side of the SPEC §5.8 propagation-node
// protocol: packing a message in propagated form and bundling it for
// upload to a propagation node. The server role (storing and serving
// messages) and client retrieval (/get) are out of scope — recipients of
// this service run full clients (Sideband et al.) that fetch their own
// mail.

// PropagationNodeInfo is the parsed lxmf.propagation announce app_data
// (SPEC §5.8.5): at least 7 elements, 8 since LXMF 1.3. Element [6]
// (operator metadata dict) is intentionally not surfaced; nothing in the
// send path needs it.
//
// Costs are fractional since LXMF 1.3. The int fields are whole bits,
// rounded UP — what [5] carries — and the Exact fields are the real
// costs, from [7] when the node announces it and from [5] otherwise.
type PropagationNodeInfo struct {
	Timebase           int64 // [1] node clock, unix seconds
	Enabled            bool  // [2] accepting messages right now?
	PerTransferLimitKB int64 // [3] per-transfer cap in KB (0 = unlimited)
	PerSyncLimitKB     int64 // [4] per-sync incoming cap in KB
	StampCost          int   // ceil of the PoW cost required on submitted messages (0 = none)
	StampCostFlex      int   // ceil of the tolerance below StampCost still accepted
	PeeringCost        int   // ceil of the PoW cost for node-to-node peering keys

	ExactStampCost     float64 // [7][0] / [5][0]
	ExactStampCostFlex float64 // [7][1] / [5][1]: the node accepts stamps worth ≥ max(0, cost − flex)
	ExactPeeringCost   float64 // [7][2] / [5][2]
}

// maxAnnouncedLimitKB clamps announced transfer/sync limits (1 GiB).
// Larger values are meaningless for LXMF bundles and only serve to
// overflow the byte-comparison arithmetic.
const maxAnnouncedLimitKB = 1 << 20

// ErrPropagationAppData is wrapped by every ParsePropagationNodeAppData
// failure so callers can errors.Is a malformed announce without matching
// message text.
var ErrPropagationAppData = errors.New("invalid lxmf.propagation announce app_data")

// PropagationLinkCost is LXMRouter.PROPAGATION_LINK_COST: the link-request
// stamp cost an LXMF propagation node requires and announces (SPEC
// §6.1.1, §4.7). Equal to DeliveryLinkCost.
const PropagationLinkCost = 3.25

// ParsePropagationNodeAppData decodes the §5.8.5 announce payload,
// mirroring upstream pn_announce_data_is_valid: at least 7 elements with
// type-correct positions — LXMF 1.3 nodes announce 8, and a reader that
// insists on 7 rejects all of them. Element [5] MUST be a 3-element list
// of numbers, int or float — the spec calls out misparsing it as a
// single integer as the most common interop break, so we reject that
// shape explicitly rather than tolerating it. An eighth element, when
// present, must be a 3-element list of numbers too, and is preferred:
// it carries the fractional costs [5] rounds up.
//
// We do not require the PN_META_IMPL_NAME / PN_META_VERSION keys LXMF
// 1.3.2 checks for in [6]: upstream nodes have carried both since LXMF
// 1.2, and we are a client choosing where to submit, not a peer.
func ParsePropagationNodeAppData(appData []byte) (*PropagationNodeInfo, error) {
	if len(appData) == 0 {
		return nil, fmt.Errorf("%w: empty", ErrPropagationAppData)
	}
	var elems []msgpack.RawMessage
	if err := safeUnmarshal(appData, &elems); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPropagationAppData, err)
	}
	if len(elems) < 7 {
		return nil, fmt.Errorf("%w: %d elements, want at least 7", ErrPropagationAppData, len(elems))
	}

	info := &PropagationNodeInfo{}
	if err := safeUnmarshal(elems[1], &info.Timebase); err != nil {
		return nil, fmt.Errorf("%w: timebase: %v", ErrPropagationAppData, err)
	}
	if err := safeUnmarshal(elems[2], &info.Enabled); err != nil {
		return nil, fmt.Errorf("%w: node_state: %v", ErrPropagationAppData, err)
	}
	// [3]/[4] are ints in current upstream but were None in older
	// releases; tolerate nil as 0 (no declared limit).
	if err := decodeOptionalInt(elems[3], &info.PerTransferLimitKB); err != nil {
		return nil, fmt.Errorf("%w: per_transfer_limit: %v", ErrPropagationAppData, err)
	}
	if err := decodeOptionalInt(elems[4], &info.PerSyncLimitKB); err != nil {
		return nil, fmt.Errorf("%w: per_sync_limit: %v", ErrPropagationAppData, err)
	}
	// Clamp announced limits to a sane range. These are attacker-chosen
	// int64s: SendPropagated computes `limit * 1000` to compare against
	// the bundle size, which OVERFLOWS near MaxInt64 and can wrap
	// negative — making the comparison always true and rejecting every
	// bundle, i.e. a blackhole by arithmetic. (The float path can also
	// yield an unspecified value from NaN/Inf.)
	if info.PerTransferLimitKB < 0 || info.PerTransferLimitKB > maxAnnouncedLimitKB {
		info.PerTransferLimitKB = maxAnnouncedLimitKB
	}
	if info.PerSyncLimitKB < 0 || info.PerSyncLimitKB > maxAnnouncedLimitKB {
		info.PerSyncLimitKB = maxAnnouncedLimitKB
	}

	ceilCosts, err := decodeCostTriple(elems[5])
	if err != nil {
		return nil, fmt.Errorf("%w: element [5]: %v", ErrPropagationAppData, err)
	}
	exact := ceilCosts
	// TODO upstream: "Transitional mechanism, remove after 1.6.2" — [7]
	// is expected to disappear once [5] carries the fractional costs.
	if len(elems) > 7 {
		if exact, err = decodeCostTriple(elems[7]); err != nil {
			return nil, fmt.Errorf("%w: element [7]: %v", ErrPropagationAppData, err)
		}
	}
	for i, c := range exact {
		// Upstream's get_outbound_propagation_cost clamps to
		// 0..STAMP_COST_CAP.
		exact[i] = math.Max(0, math.Min(c, rns.StampCostCap))
	}
	info.ExactStampCost, info.ExactStampCostFlex, info.ExactPeeringCost = exact[0], exact[1], exact[2]
	info.StampCost = int(math.Ceil(exact[0]))
	info.StampCostFlex = int(math.Ceil(exact[1]))
	info.PeeringCost = int(math.Ceil(exact[2]))
	return info, nil
}

// decodeCostTriple decodes a §5.8.5 cost list: exactly three numbers,
// int or float, nil read as 0.
func decodeCostTriple(raw msgpack.RawMessage) ([3]float64, error) {
	var out [3]float64
	var costs []msgpack.RawMessage
	if err := safeUnmarshal(raw, &costs); err != nil {
		return out, fmt.Errorf("must be a 3-element list, not a scalar: %v", err)
	}
	if len(costs) != 3 {
		return out, fmt.Errorf("has %d entries, want 3", len(costs))
	}
	for i, c := range costs {
		if len(c) == 0 || (len(c) == 1 && c[0] == msgpackNil) {
			continue
		}
		var f float64
		if err := safeUnmarshal(c, &f); err != nil {
			return out, fmt.Errorf("entry %d: %v", i, err)
		}
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return out, fmt.Errorf("entry %d: non-finite %v", i, f)
		}
		out[i] = f
	}
	return out, nil
}

// decodeOptionalInt decodes a msgpack numeric, treating nil as 0. Older
// LXMF releases announce None for unset limits/costs, and live nodes
// have been observed announcing limits as msgpack float64 (Python
// config arithmetic like `limit_mb * 1000` produces a float) — accept
// int, float (truncated), and nil. A msgpack nil element surfaces
// either as the 0xc0 marker or as an empty RawMessage, depending on
// the decoder path — accept both.
func decodeOptionalInt(raw msgpack.RawMessage, out *int64) error {
	if len(raw) == 0 || (len(raw) == 1 && raw[0] == msgpackNil) {
		*out = 0
		return nil
	}
	if err := safeUnmarshal(raw, out); err == nil {
		return nil
	}
	var f float64
	if err := safeUnmarshal(raw, &f); err != nil {
		return err
	}
	*out = int64(f)
	return nil
}

// SignAndPackPropagated builds the propagated-form LXMF wire body
// (SPEC §5.8 / flows/send-propagated-lxmf.md step 2):
//
//	lxmf_data = dest_hash(16) || TokenEncrypt(source_hash(16) || sig(64) || msgpack_payload)
//
// The encrypted plaintext is byte-identical to the opportunistic form —
// the recipient runs the same decrypt+parse+verify path regardless of
// how the message arrived — but there is no single-packet size cap; the
// bundle rides a Link (packet or Resource) to the propagation node.
// The recipient's dest_hash is prepended in the clear so the node can
// key the message to its intended recipient; the node never decrypts.
//
// transientID is SHA256(lxmf_data) — the propagation store key and the
// workblock material for an optional propagation stamp (append the stamp
// to lxmf_data AFTER computing transientID; the stamp is derived from
// it). msgID is the recipient-view LXMF message_id, same as the other
// pack variants.
func SignAndPackPropagated(senderID *rns.Identity, senderDestHash, destHash, recipientX25519Pub, recipientIdentityHash []byte, title, content []byte, fields map[any]any) (lxmfData, transientID, msgID []byte, err error) {
	return signAndPackPropagatedAt(senderID, senderDestHash, destHash, recipientX25519Pub, recipientIdentityHash, title, content, fields, time.Now(), StampOptions{})
}

// SignAndPackPropagatedStamped is SignAndPackPropagated with a §5.7
// delivery stamp for the RECIPIENT attached when opts.Cost > 0.
//
// A propagated message carries up to two independent stamps, and they are
// not interchangeable: this one is ground over the message_id, lives
// inside the encrypted payload as element [4], and is validated by the
// recipient when they retrieve the message. The propagation stamp is
// ground over the transient_id, appended in the clear after this function
// returns, and is validated by the NODE before it agrees to store
// anything. A node stamp does nothing for a recipient who enforces
// stamps, which is why store-and-forward delivery needs both.
func SignAndPackPropagatedStamped(senderID *rns.Identity, senderDestHash, destHash, recipientX25519Pub, recipientIdentityHash []byte, title, content []byte, fields map[any]any, opts StampOptions) (lxmfData, transientID, msgID []byte, err error) {
	return signAndPackPropagatedAt(senderID, senderDestHash, destHash, recipientX25519Pub, recipientIdentityHash, title, content, fields, time.Now(), opts)
}

func signAndPackPropagatedAt(senderID *rns.Identity, senderDestHash, destHash, recipientX25519Pub, recipientIdentityHash []byte, title, content []byte, fields map[any]any, ts time.Time, opts StampOptions) (lxmfData, transientID, msgID []byte, err error) {
	payload, sig, id, err := packSignedAndStamped(senderID, senderDestHash, destHash, title, content, fields, ts, opts)
	if err != nil {
		return nil, nil, nil, err
	}

	plain := make([]byte, 0, rns.IdentityHashLen+len(sig)+len(payload))
	plain = append(plain, senderDestHash...)
	plain = append(plain, sig...)
	plain = append(plain, payload...)

	ciphertext, err := rns.TokenEncrypt(plain, recipientX25519Pub, recipientIdentityHash)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("encrypt propagated body: %w", err)
	}

	lxmfData = make([]byte, 0, rns.IdentityHashLen+len(ciphertext))
	lxmfData = append(lxmfData, destHash...)
	lxmfData = append(lxmfData, ciphertext...)

	tid := sha256.Sum256(lxmfData)
	return lxmfData, tid[:], id, nil
}

// PackPropagationBundle wraps one or more propagated-form bodies in the
// outer envelope a propagation node expects on upload (SPEC §5.8 /
// flows/send-propagated-lxmf.md step 2):
//
//	msgpack.packb([timebase_seconds(float64), [lxmf_data_1, ...]])
func PackPropagationBundle(ts time.Time, lxmfData ...[]byte) ([]byte, error) {
	if len(lxmfData) == 0 {
		return nil, errors.New("propagation bundle needs at least one message")
	}
	bodies := make([]any, len(lxmfData))
	for i, d := range lxmfData {
		bodies[i] = d
	}
	tsSeconds := float64(ts.UnixMicro()) / 1_000_000.0
	// No integers in this envelope today, so canonical is a no-op on
	// the bytes; used anyway so the whole outbound msgpack surface has
	// one encoder (SPEC §5.6.1).
	out, err := canonicalMarshal([]any{tsSeconds, bodies})
	if err != nil {
		return nil, fmt.Errorf("marshal propagation bundle: %w", err)
	}
	return out, nil
}
