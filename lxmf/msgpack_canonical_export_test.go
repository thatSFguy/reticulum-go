package lxmf

import (
	"bytes"
	"testing"

	"github.com/vmihailenco/msgpack/v5"
)

// CanonicalMarshal must be the wire encoding, which is what makes it
// differ from msgpack.Marshal on wide integer types.
func TestCanonicalMarshalIsTheWireEncoding(t *testing.T) {
	// One key: a map with more encodes in random iteration order.
	v := map[uint64]any{6: uint64(1)}
	got, err := CanonicalMarshal(v)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := canonicalMarshal(v)
	if !bytes.Equal(got, want) {
		t.Fatalf("CanonicalMarshal %x != canonicalMarshal %x", got, want)
	}
	wide, _ := msgpack.Marshal(v)
	if len(got) >= len(wide) {
		t.Fatalf("canonical %d bytes, msgpack.Marshal %d: compact ints not applied", len(got), len(wide))
	}
}
