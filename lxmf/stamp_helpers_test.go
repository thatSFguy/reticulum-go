package lxmf

import (
	"math/bits"

	"github.com/thatSFguy/reticulum-go/rns"
)

// workblockExpandRoundsPN is WORKBLOCK_EXPAND_ROUNDS_PN_LEGACY: the
// 1000-round propagation workblock LXMF ≤ 1.3.1 used. Production code no
// longer builds it; the upstream fixture still pins it.
const workblockExpandRoundsPN = 1000

// leadingZeroBits counts consecutive zero bits from the front of b.
func leadingZeroBits(b []byte) int {
	for i, by := range b {
		if by != 0 {
			return i*8 + bits.LeadingZeros8(by)
		}
	}
	return len(b) * 8
}

// stampValid is the whole-number stamp_valid of LXMF ≤ 1.2.
func stampValid(stamp []byte, cost int, workblock []byte) bool {
	return leadingZeroBits(stampDigest(workblock, stamp)) >= cost
}

// nonExpandedWorkblock is the LXMF 1.3.2 workblock: the material itself
// (SPEC §5.7.2). Shaped like stampWorkblock so tests read alike.
func nonExpandedWorkblock(material []byte) ([]byte, error) { return material, nil }

// testAnnounce builds an announce the way an LXMF destination does,
// declaring DeliveryLinkCost in its §4.7 trailer, so initiators grind
// the 3.25-bit link-request stamp LXMF asks for rather than the 12.5-bit
// RNS default — which under -race outruns the tests' handshake
// deadlines.
func testAnnounce(id *rns.Identity, fullName string, appData, ratchetPub []byte) (*rns.Packet, error) {
	lc := DeliveryLinkCost
	return rns.BuildAnnounceWithOptions(id, fullName, appData, ratchetPub, rns.ContextNone, rns.AnnounceOptions{LinkCost: &lc})
}

// pnLinkCost is addressable for LocalDestination.LinkCost.
var pnLinkCost = PropagationLinkCost
