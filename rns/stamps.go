package rns

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"math/big"
	"math/bits"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
)

// Fractional stamp costs (SPEC §5.7.2).
//
// Since RNS 1.6 / LXMF 1.3 a stamp cost is a fixed-point value with 8
// fractional bits, and the target a stamp's SHA-256 must not exceed is
// ≈ 2^(256 − cost). Upstream computes the fractional part from a
// 256-entry mantissa table it ships as literals (RNS/Stamps.py TAB,
// TAB[f] = floor(2^33 · 2^(f/256))) and checks against a digest at import.
// The spec is explicit that a floating-point 2**x approximation is not
// good enough: a target one unit off accepts or rejects stamps upstream
// treats the other way. stampTab below is copied verbatim from RNS 1.6.2,
// and TestStampTabDigest pins it to upstream's TAB_DIGEST.
//
// For a whole-number cost c the target is exactly 1 << (256 − c), so
// integer-cost stamps are bit-compatible with LXMF ≤ 1.2 in both
// directions.
const (
	// StampCostCap is RNS.Transport.STAMP_COST_CAP: costs are clamped to
	// 0..100.
	StampCostCap = 100
	// stampCostFPBits / stampCostFP are COST_FP_BITS / COST_FP.
	stampCostFPBits = 8
	stampCostFP     = 1 << stampCostFPBits
	// stampMantissaBits is MANTISSA_BITS.
	stampMantissaBits = 33
	// stampTabDigest is upstream's TAB_DIGEST: SHA-256 of the decimal
	// table values joined with ",".
	stampTabDigest = "55ba3ce1df224895b0dfdc102eb4359fc2f5a7efefee68df0cc90c8a8ac24f48"
)

// stampTab is RNS/Stamps.py TAB at RNS 1.6.2. Do not regenerate it from a
// formula; see the comment above.
var stampTab = [stampCostFP]uint64{
	0x200000000, 0x201635f4b, 0x202c7b53f, 0x2042d0287,
	0x2059347ce, 0x206fa85c2, 0x20862bd0d, 0x209cbee5e,
	0x20b361a62, 0x20ca141c7, 0x20e0d653b, 0x20f7a856e,
	0x210e8a30e, 0x21257becc, 0x213c7d958, 0x21538f363,
	0x216ab0d9f, 0x2181e28bc, 0x21992456e, 0x21b076467,
	0x21c7d865a, 0x21df4abfb, 0x21f6cd5ff, 0x220e6051a,
	0x222603a02, 0x223db756b, 0x22557b80d, 0x226d5029e,
	0x2285355d5, 0x229d2b269, 0x22b531914, 0x22cd48a8e,
	0x22e57078f, 0x22fda90d2, 0x2315f2711, 0x232e4cb06,
	0x2346b7d6d, 0x235f33f02, 0x2377c1080, 0x23905f2a5,
	0x23a90e62d, 0x23c1cebd6, 0x23daa045f, 0x23f383087,
	0x240c7710c, 0x24257c6af, 0x243e9322f, 0x2457bb44f,
	0x2470f4dce, 0x248a3ff70, 0x24a39c9f6, 0x24bd0ae23,
	0x24d68acbc, 0x24f01c683, 0x2509bfc3e, 0x252374eb2,
	0x253d3bea3, 0x255714cda, 0x2570ffa1b, 0x258afc72e,
	0x25a50b4dc, 0x25bf2c3ec, 0x25d95f527, 0x25f3a4957,
	0x260dfc146, 0x262865dbd, 0x2642e1f89, 0x265d70775,
	0x26781164c, 0x2692c4cdc, 0x26ad8abf2, 0x26c86345b,
	0x26e34e6e7, 0x26fe4c463, 0x27195cda0, 0x27348036e,
	0x274fb669c, 0x276aff7fd, 0x27865b862, 0x27a1ca89d,
	0x27bd4c982, 0x27d8e1be3, 0x27f48a095, 0x28104586c,
	0x282c1443e, 0x2847f64e1, 0x2863ebb2a, 0x287ff47f0,
	0x289c10c0c, 0x28b840854, 0x28d483da3, 0x28f0dacd1,
	0x290d456b8, 0x2929c3c32, 0x294655e1a, 0x2962fbd4d,
	0x297fb5aa6, 0x299c83702, 0x29b96533f, 0x29d65b03b,
	0x29f364ed3, 0x2a1082fe8, 0x2a2db5459, 0x2a4afbd07,
	0x2a6856ad3, 0x2a85c5e9e, 0x2aa34994b, 0x2ac0e1bbd,
	0x2ade8e6d6, 0x2afc4fb7c, 0x2b1a25a92, 0x2b38104ff,
	0x2b560fba9, 0x2b7423f75, 0x2b924d14b, 0x2bb08b213,
	0x2bcede2b5, 0x2bed4641b, 0x2c0bc372e, 0x2c2a55cd9,
	0x2c48fd607, 0x2c67ba3a3, 0x2c868c699, 0x2ca573fd7,
	0x2cc47104a, 0x2ce3838e1, 0x2d02aba89, 0x2d21e9633,
	0x2d413cccf, 0x2d60a5f4e, 0x2d8024ea1, 0x2d9fb9bba,
	0x2dbf6478c, 0x2ddf2530b, 0x2dfefbf2a, 0x2e1ee8cde,
	0x2e3eebd1d, 0x2e5f050dd, 0x2e7f34914, 0x2e9f7a6ba,
	0x2ebfd6ac8, 0x2ee049635, 0x2f00d29fb, 0x2f2172715,
	0x2f4228e7d, 0x2f62f612e, 0x2f83da026, 0x2fa4d4c5f,
	0x2fc5e66d9, 0x2fe70f092, 0x30084ea87, 0x3029a55ba,
	0x304b13329, 0x306c983d7, 0x308e348c4, 0x30afe82f3,
	0x30d1b3368, 0x30f395b26, 0x31158fb31, 0x3137a148f,
	0x3159ca845, 0x317c0b75a, 0x319e642d6, 0x31c0d4bc1,
	0x31e35d322, 0x3205fda05, 0x3228b6172, 0x324b86a75,
	0x326e6f619, 0x32917056b, 0x32b489979, 0x32d7bb34e,
	0x32fb053fb, 0x331e67c8f, 0x3341e2e19, 0x3365769aa,
	0x338923054, 0x33ace8329, 0x33d0c633c, 0x33f4bd1a0,
	0x3418ccf6b, 0x343cf5db1, 0x346137d89, 0x348593008,
	0x34aa07647, 0x34ce9515e, 0x34f33c266, 0x3517fca78,
	0x353cd6aaf, 0x3561ca426, 0x3586d77fa, 0x35abfe747,
	0x35d13f32b, 0x35f699cc4, 0x361c0e531, 0x36419cd93,
	0x366745709, 0x368d082b6, 0x36b2e51bc, 0x36d8dc53e,
	0x36feede5f, 0x372519e44, 0x374b60614, 0x3771c16f3,
	0x37983d209, 0x37bed387e, 0x37e584b7a, 0x380c50c28,
	0x383337bb0, 0x385a39b3f, 0x388156bff, 0x38a88ef1f,
	0x38cfe25ca, 0x38f751131, 0x391edb280, 0x394680aea,
	0x396e41b9d, 0x39961e5cd, 0x39be16aab, 0x39e62ab6b,
	0x3a0e5a940, 0x3a36a6561, 0x3a5f0e101, 0x3a8791d59,
	0x3ab031b9f, 0x3ad8edd0c, 0x3b01c62d9, 0x3b2abae3f,
	0x3b53cc07b, 0x3b7cf9ac7, 0x3ba643e60, 0x3bcfaac83,
	0x3bf92e66f, 0x3c22ced63, 0x3c4c8c29e, 0x3c7666762,
	0x3ca05dcf1, 0x3cca7248c, 0x3cf4a3f78, 0x3d1ef2ef9,
	0x3d495f454, 0x3d73e90cf, 0x3d9e905b1, 0x3dc955443,
	0x3df437dcc, 0x3e1f38396, 0x3e4a566ed, 0x3e759291b,
	0x3ea0ecb6d, 0x3ecc64f31, 0x3ef7fb5b3, 0x3f23b0044,
	0x3f4f83033, 0x3f7b746d2, 0x3fa784571, 0x3fd3b2d65,
}

// StampCostToFP is upstream cost_to_fp: round to the nearest 1/256 and
// clamp to 0..StampCostCap.
func StampCostToFP(cost float64) int {
	if math.IsNaN(cost) {
		return 0
	}
	v := math.Floor(cost*stampCostFP + 0.5)
	if v < 0 {
		return 0
	}
	if v > StampCostCap*stampCostFP {
		return StampCostCap * stampCostFP
	}
	return int(v)
}

// StampCostFromFP is upstream cost_from_fp.
func StampCostFromFP(fp int) float64 { return float64(fp) / stampCostFP }

// QuantizeStampCost is upstream quantize_cost: the cost as it will
// actually be compared.
func QuantizeStampCost(cost float64) float64 { return StampCostFromFP(StampCostToFP(cost)) }

// StampTarget is the value SHA-256(workblock || stamp), read as a
// big-endian integer, must not exceed. All is set when the target is
// 2^256 or more (cost 0), which every digest satisfies.
type StampTarget struct {
	Bytes [32]byte
	All   bool
}

// Met reports whether a 32-byte digest clears the target.
func (t StampTarget) Met(digest []byte) bool {
	return t.All || bytes.Compare(digest, t.Bytes[:]) <= 0
}

// StampTargetFromFP is upstream target_from_fp:
//
//	i, f = divmod(256·256 − fp, 256)
//	target = (TAB[f] << i) >> 33
func StampTargetFromFP(fp int) StampTarget {
	if fp < 0 {
		fp = 0
	}
	if fp > StampCostCap*stampCostFP {
		fp = StampCostCap * stampCostFP
	}
	rem := 256*stampCostFP - fp
	i, f := rem/stampCostFP, rem%stampCostFP
	t := new(big.Int).SetUint64(stampTab[f])
	t.Lsh(t, uint(i))
	t.Rsh(t, stampMantissaBits)
	var out StampTarget
	if t.BitLen() > 256 {
		out.All = true
		return out
	}
	t.FillBytes(out.Bytes[:])
	return out
}

// StampTargetFor is target_from_fp(cost_to_fp(cost)).
func StampTargetFor(cost float64) StampTarget { return StampTargetFromFP(StampCostToFP(cost)) }

// StampDigest is SHA-256(workblock || stamp).
func StampDigest(workblock, stamp []byte) [32]byte {
	buf := make([]byte, 0, len(workblock)+len(stamp))
	buf = append(buf, workblock...)
	buf = append(buf, stamp...)
	return sha256.Sum256(buf)
}

// StampValid is upstream stamp_valid(stamp, cost, workblock).
func StampValid(workblock, stamp []byte, cost float64) bool {
	d := StampDigest(workblock, stamp)
	return StampTargetFor(cost).Met(d[:])
}

// StampValueFP is upstream stamp_value in fixed point: the work a stamp
// actually represents, floored to the 1/256 grid. floor(value) equals the
// leading-zero count upstream calls stamp_value_legacy.
func StampValueFP(workblock, stamp []byte) int {
	d := StampDigest(workblock, stamp)
	return stampValueFPOfDigest(d[:])
}

// StampValue is StampValueFP as a float, as upstream returns it.
func StampValue(workblock, stamp []byte) float64 {
	return StampCostFromFP(StampValueFP(workblock, stamp))
}

func stampValueFPOfDigest(d []byte) int {
	hn := new(big.Int).SetBytes(d)
	if hn.Sign() == 0 {
		return 256 * stampCostFP
	}
	const nb = stampMantissaBits + 1
	bl := hn.BitLen()
	lz := 256 - bl
	if bl > nb {
		hn.Rsh(hn, uint(bl-nb))
	} else {
		hn.Lsh(hn, uint(nb-bl))
	}
	mn := hn.Uint64()
	// bisect_right(TAB, mn): number of entries <= mn.
	idx := sort.Search(len(stampTab), func(k int) bool { return stampTab[k] > mn })
	return ((lz + 1) << stampCostFPBits) - idx
}

// ErrStampSearchAborted is returned when a stamp search is cancelled or
// times out before a stamp is found.
var ErrStampSearchAborted = errors.New("stamp search aborted")

// stampWorkers is how many goroutines a stamp search uses. A var so
// tests can pin it.
var stampWorkers = runtime.NumCPU()

// GenerateStamp searches for a size-byte stamp with
// SHA-256(workblock || stamp) meeting the target for cost (upstream
// generate_stamp with a caller-built workblock). It uses every CPU and
// stops when ctx is done.
func GenerateStamp(ctx context.Context, workblock []byte, size int, cost float64) ([]byte, error) {
	if size <= 0 {
		return nil, fmt.Errorf("stamp size %d", size)
	}
	if cost < 0 || cost > StampCostCap {
		return nil, fmt.Errorf("stamp cost %v outside 0..%d", cost, StampCostCap)
	}
	target := StampTargetFor(cost)
	res, err := parallelSearch(ctx, func(stop *atomic.Bool) ([]byte, error) {
		buf := make([]byte, len(workblock)+size)
		copy(buf, workblock)
		stamp := buf[len(workblock):]
		const batch = 1024
		pool := make([]byte, batch*size)
		for !stop.Load() {
			if _, err := rand.Read(pool); err != nil {
				return nil, fmt.Errorf("stamp entropy: %w", err)
			}
			for i := 0; i < batch; i++ {
				copy(stamp, pool[i*size:(i+1)*size])
				d := sha256.Sum256(buf)
				if target.Met(d[:]) {
					return append([]byte(nil), stamp...), nil
				}
			}
		}
		return nil, nil
	})
	if err != nil {
		return nil, err
	}
	return res[0], nil
}

// GenerateStampedX25519 draws clamped X25519 keypairs until
// SHA-256(material || pub) meets the target for cost: upstream
// generate_stamped_key, where the public key itself is the stamp (SPEC
// §6.1.1). Returns (priv, pub).
func GenerateStampedX25519(ctx context.Context, material []byte, cost float64) ([]byte, []byte, error) {
	if cost < 0 || cost > StampCostCap {
		return nil, nil, fmt.Errorf("stamp cost %v outside 0..%d", cost, StampCostCap)
	}
	target := StampTargetFor(cost)
	res, err := parallelSearch(ctx, func(stop *atomic.Bool) ([]byte, error) {
		buf := make([]byte, len(material)+32)
		copy(buf, material)
		for !stop.Load() {
			priv, pub, err := newClampedX25519()
			if err != nil {
				return nil, err
			}
			copy(buf[len(material):], pub)
			d := sha256.Sum256(buf)
			if target.Met(d[:]) {
				return append(priv, pub...), nil
			}
		}
		return nil, nil
	})
	if err != nil {
		return nil, nil, err
	}
	return res[0][:32], res[0][32:], nil
}

// parallelSearch runs work on stampWorkers goroutines until one returns a
// result, one fails, or ctx ends.
func parallelSearch(ctx context.Context, work func(stop *atomic.Bool) ([]byte, error)) ([][]byte, error) {
	var stop atomic.Bool
	var once sync.Once
	var found []byte
	var ferr error
	var wg sync.WaitGroup
	done := make(chan struct{})
	n := stampWorkers
	if n < 1 {
		n = 1
	}
	for w := 0; w < n; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := work(&stop)
			if r != nil || err != nil {
				once.Do(func() {
					found, ferr = r, err
					stop.Store(true)
					close(done)
				})
			}
		}()
	}
	select {
	case <-done:
	case <-ctx.Done():
		stop.Store(true)
	}
	wg.Wait()
	if ferr != nil {
		return nil, ferr
	}
	if found == nil {
		return nil, fmt.Errorf("%w: %v", ErrStampSearchAborted, ctx.Err())
	}
	return [][]byte{found}, nil
}

// leadingZeroBits counts consecutive zero bits from the front of b.
func leadingZeroBits(b []byte) int {
	n := 0
	for _, by := range b {
		if by != 0 {
			return n + bits.LeadingZeros8(by)
		}
		n += 8
	}
	return n
}
