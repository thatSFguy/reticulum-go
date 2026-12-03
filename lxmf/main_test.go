package lxmf

import (
	"os"
	"testing"

	"github.com/thatSFguy/reticulum-go/rns"
)

// TestMain makes SPEC §4.7 announce stamps cheap: a real one takes
// seconds per destination and these tests mint many identities.
func TestMain(m *testing.M) {
	rns.SetAnnounceStampDifficultyForTesting(6, 6)
	// And link-request stamps (SPEC §6.1.1): 12.5 bits outruns the
	// 15 s stamp timeout under -race.
	rns.SetDefaultLinkCostForTesting(4)
	os.Exit(m.Run())
}
