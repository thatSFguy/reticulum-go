package rns

import (
	"os"
	"testing"
)

// TestMain makes announce stamps cheap: a real SPEC §4.7 stamp takes
// seconds per destination and the suite mints hundreds of identities.
// Tests that check upstream interop restore the real values locally.
func TestMain(m *testing.M) {
	SetAnnounceStampDifficultyForTesting(6, 6)
	// And link-request stamps (SPEC §6.1.1): 12.5 bits outruns the
	// 15 s stamp timeout under -race.
	SetDefaultLinkCostForTesting(4)
	os.Exit(m.Run())
}
