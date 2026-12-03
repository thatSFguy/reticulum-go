package lxmf

import "math/bits"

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
