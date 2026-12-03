package lxmf

import (
	"bytes"
	"testing"
	"time"

	"github.com/thatSFguy/reticulum-go/rns"
)

// A propagated upload too large for one link packet goes as a Resource,
// and LXMF 1.3 sets the §10.4 application flag on it (LXMF/LXMessage.py
// __as_resource → `app_flag=True`). A node with from_static_only refuses
// a propagation resource without the flag from any peer not on its
// static list (LXMF/LXMRouter.py propagation_resource_advertised) — i.e.
// from every client — so leaving it off makes uploads to such a node
// fail for us while they work for Sideband.
func TestSendPropagatedResourceCarriesAppFlag(t *testing.T) {
	f := newPNFixture(t, validPNAppData(t, true, 0, 0))

	content := bytes.Repeat([]byte("propagated resource body "), 80) // ~2 KB: past LinkMDU
	if _, err := f.delA.SendPropagated(f.nodeDest, f.bobDest, nil, content, nil); err != nil {
		t.Fatalf("SendPropagated: %v", err)
	}
	lxmfData := decodeBundle(t, f.waitForUpload(t))
	if !bytes.Equal(lxmfData[:rns.IdentityHashLen], f.bobDest) {
		t.Fatalf("upload not keyed to bob")
	}

	// The link alice used is cached; its keys decrypt the advertisement.
	link, err := f.tA.AcquireLink(f.nodeDest, time.Second)
	if err != nil {
		t.Fatalf("AcquireLink: %v", err)
	}
	advs := 0
	for _, raw := range f.sentByA.snapshot() {
		pkt, err := rns.ParsePacket(raw)
		if err != nil || pkt.Context != rns.ContextResourceADV {
			continue
		}
		plain, err := rns.LinkTokenDecrypt(pkt.Data, link.Signing, link.Encryption)
		if err != nil {
			t.Fatalf("ADV did not decrypt under the upload link's keys: %v", err)
		}
		adv, err := rns.ParseResourceAdv(plain)
		if err != nil {
			t.Fatalf("ParseResourceAdv: %v", err)
		}
		advs++
		if !adv.HasFlag(rns.ResourceFlagApp) {
			t.Errorf("propagation upload advertised f=0x%02x without the app flag (0x%02x)", adv.Flags, rns.ResourceFlagApp)
		}
	}
	if advs == 0 {
		t.Fatal("no RESOURCE_ADV on the wire — the upload did not go as a Resource, so this test proves nothing")
	}
}
