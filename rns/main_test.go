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
	os.Exit(m.Run())
}
