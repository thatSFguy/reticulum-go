package lxmf

import "testing"

// The download round carries a per-transfer limit, by default the one
// every upstream client sends: DELIVERY_LIMIT = 1000 KB as /get element
// [2] (SPEC §5.8.3; LXMF/LXMRouter.py message_list_response). Without
// it the node packs everything it holds for us into one response.
func TestRetrieveSendsTransferLimit(t *testing.T) {
	cases := []struct {
		name    string
		opt     int
		want    int64
		present bool
	}{
		{"default is upstream DELIVERY_LIMIT", 0, DefaultRetrieveTransferLimitKB, true},
		{"explicit override", 250, 250, true},
		{"negative omits it", -1, 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newRetrieveFixture(t, 1)
			if _, err := f.delA.RetrievePropagated(f.nodeDest, RetrieveOptions{TransferLimitKB: tc.opt}); err != nil {
				t.Fatalf("RetrievePropagated: %v", err)
			}
			f.node.mu.Lock()
			defer f.node.mu.Unlock()
			if len(f.node.rounds) < 2 {
				t.Fatalf("%d /get rounds, want the download round", len(f.node.rounds))
			}
			dl := f.node.rounds[1]
			if !tc.present {
				if len(dl) != 2 {
					t.Errorf("download /get has %d elements, want 2 (limit omitted)", len(dl))
				}
				return
			}
			if len(dl) != 3 {
				t.Fatalf("download /get has %d elements, want 3", len(dl))
			}
			got, ok := asInt64(dl[2])
			if !ok || got != tc.want {
				t.Errorf("transfer limit = %v (%T), want %d", dl[2], dl[2], tc.want)
			}
		})
	}
	if DefaultRetrieveTransferLimitKB != 1000 {
		t.Errorf("DefaultRetrieveTransferLimitKB = %d, want upstream's 1000", DefaultRetrieveTransferLimitKB)
	}
}

func asInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case int:
		return int64(n), true
	case int8:
		return int64(n), true
	case int16:
		return int64(n), true
	case int32:
		return int64(n), true
	case int64:
		return n, true
	case uint8:
		return int64(n), true
	case uint16:
		return int64(n), true
	case uint32:
		return int64(n), true
	case uint64:
		return int64(n), true
	}
	return 0, false
}
