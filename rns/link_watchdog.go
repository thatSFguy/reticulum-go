package rns

import (
	"encoding/binary"
	"errors"
	"math"
	"time"
)

// SPEC §6.7.1 / §6.7.2 — link keepalive cadence and staleness, mirrored
// from RNS/Link.py (KEEPALIVE_MAX, KEEPALIVE_MIN, KEEPALIVE_MAX_RTT,
// STALE_FACTOR, STALE_GRACE, WATCHDOG_MAX_SLEEP).
//
// The keepalive interval is not a fixed number: upstream derives it from
// the link's measured RTT, keepalive = clamp(rtt × 360/1.75, 5s, 360s),
// and goes stale after 2 × keepalive of inbound silence. A peer on a
// fast link therefore expects traffic every few seconds, and an
// implementation that pings on a fixed multi-minute timer is torn down
// by every upstream responder it talks to.
const (
	// LinkKeepaliveMax is KEEPALIVE_MAX, and also the interval a link
	// uses before its RTT is known (upstream's KEEPALIVE default).
	LinkKeepaliveMax = 360 * time.Second
	// LinkKeepaliveMin is KEEPALIVE_MIN, the floor of the RTT-derived
	// interval.
	LinkKeepaliveMin = 5 * time.Second
	// LinkKeepaliveMaxRTT is KEEPALIVE_MAX_RTT: the RTT at which the
	// derived interval reaches LinkKeepaliveMax.
	LinkKeepaliveMaxRTT = 1750 * time.Millisecond
	// LinkStaleFactor is STALE_FACTOR: stale_time = keepalive × this.
	LinkStaleFactor = 2
	// LinkStaleGrace is how long a STALE link waits for inbound traffic
	// before it is closed with TeardownTimeout. Upstream schedules
	// RTT × 4 + STALE_GRACE but caps every watchdog sleep at
	// WATCHDOG_MAX_SLEEP = 5s, and RTT × 4 + 5 is never below 5, so the
	// effective grace is always 5s (SPEC §6.7.2).
	LinkStaleGrace = 5 * time.Second
)

// LinkKeepaliveForRTT is upstream's __update_keepalive (RNS/Link.py:908):
// the RTT scaled by KEEPALIVE_MAX/KEEPALIVE_MAX_RTT and clamped to
// [LinkKeepaliveMin, LinkKeepaliveMax]. An unknown RTT (≤ 0) gives
// LinkKeepaliveMax, upstream's value before the first measurement.
func LinkKeepaliveForRTT(rtt time.Duration) time.Duration {
	if rtt <= 0 {
		return LinkKeepaliveMax
	}
	ka := time.Duration(float64(rtt) * float64(LinkKeepaliveMax) / float64(LinkKeepaliveMaxRTT))
	if ka > LinkKeepaliveMax {
		ka = LinkKeepaliveMax
	}
	if ka < LinkKeepaliveMin {
		ka = LinkKeepaliveMin
	}
	return ka
}

// RTT returns the link's measured round-trip time, or 0 if it has not
// been measured. The initiator measures LINKREQUEST → LRPROOF; the
// responder takes max(its own LINKREQUEST → LRRTT measurement, the
// value the initiator reports in the LRRTT), exactly as upstream's
// validate_proof and rtt_packet do (RNS/Link.py:528, 628-642).
func (l *Link) RTT() time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.rtt
}

// Keepalive returns the link's §6.7.1 keepalive interval, derived from
// its RTT.
func (l *Link) Keepalive() time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	return LinkKeepaliveForRTT(l.rtt)
}

// IsStale reports whether the watchdog has marked the link STALE
// (§6.7.2): no inbound traffic for 2 × keepalive. A stale link stays
// usable — Link.State remains LinkActive — and returns to normal on the
// next inbound packet; if none arrives within LinkStaleGrace it is
// closed with TeardownTimeout.
func (l *Link) IsStale() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.stale
}

// staleAnchorLocked is upstream's watchdog anchor
// max(last_inbound, last_proof, activated_at) (RNS/Link.py:859).
// CreatedAt stands in for activated_at on a link that never recorded
// one, so a hand-built link is not born stale. Caller holds l.mu.
func (l *Link) staleAnchorLocked() time.Time {
	anchor := l.CreatedAt
	for _, t := range []time.Time{l.activatedAt, l.lastInbound, l.lastProof} {
		if t.After(anchor) {
			anchor = t
		}
	}
	return anchor
}

// lastOutboundLocked is last_outbound, which upstream first sets when
// the handshake packet goes out (RNS/Link.py:416 for the LINKREQUEST,
// :486 for the LRPROOF). Our LINKREQUEST is not addressed to the link,
// so noteLinkOutbound does not see it; CreatedAt stands in. Caller
// holds l.mu.
func (l *Link) lastOutboundLocked() time.Time {
	if l.lastOutbound.Before(l.CreatedAt) {
		return l.CreatedAt
	}
	return l.lastOutbound
}

// noteInboundLocked records an inbound packet the link accepts as life:
// it refreshes last_inbound (§6.7.5 rule 1), the idle clock, and pulls a
// STALE link back to normal (RNS/Link.py:1060). Caller holds l.mu.
func (l *Link) noteInboundLocked(now time.Time) {
	l.lastInbound = now
	l.LastActivity = now
	l.stale = false
}

// noteLinkOutbound is upstream's Packet.send hook for link destinations
// (RNS/Packet.py:309, Link.had_outbound): every packet we put on a link
// refreshes last_outbound, which gates both the initiator's keepalive
// and the responder's pong.
func (t *Transport) noteLinkOutbound(p *Packet) {
	if p == nil || p.DestinationType != DestinationLink || len(p.DestHash) != IdentityHashLen {
		return
	}
	l := t.linkManager.Get(p.DestHash)
	if l == nil {
		return
	}
	now := time.Now()
	l.mu.Lock()
	l.lastOutbound = now
	if p.PacketType == PacketData && p.Context == ContextKeepalive {
		l.lastKeepalive = now
	}
	l.mu.Unlock()
}

// handleLRRTT is the responder half of the RTT exchange (RNS/Link.py
// rtt_packet, :628-642): rtt = max(measured LINKREQUEST → LRRTT, the
// initiator's reported value). Our responder link is Active from the
// LINKREQUEST, so this does not gate activation — but it is the RTT
// that sets the §6.7.1 keepalive, and without it a responder keeps
// upstream's 360s default, answers pongs on that cadence, and an
// upstream initiator on a fast link (keepalive 5s, stale at 10s) tears
// the link down for silence.
//
// The LRRTT is also the first packet an upstream initiator encrypts
// under the session key, so it authenticates the link.
func (t *Transport) handleLRRTT(p *Packet) {
	l := t.linkManager.Get(p.DestHash)
	if l == nil {
		return
	}
	l.mu.Lock()
	if l.State != LinkActive || l.responderIdentity == nil || l.rttReceived {
		l.mu.Unlock()
		return
	}
	signing, encryption := l.Signing, l.Encryption
	requestAt := l.CreatedAt
	l.mu.Unlock()

	measured := time.Since(requestAt)
	plaintext, err := LinkTokenDecrypt(p.Data, signing, encryption)
	if err != nil {
		logAt(t.logger, LogInfo, "LRRTT decrypt: %v", err)
		return
	}
	reported, err := parseMsgpackFloat(plaintext)
	if err != nil {
		logAt(t.logger, LogInfo, "LRRTT body: %v", err)
		return
	}
	rtt := measured
	if r := time.Duration(reported * float64(time.Second)); r > rtt {
		rtt = r
	}
	now := time.Now()
	l.mu.Lock()
	if !l.rttReceived {
		l.rttReceived = true
		l.rtt = rtt
		l.activatedAt = now
	}
	l.authenticated = true
	l.noteInboundLocked(now)
	l.mu.Unlock()
	logAt(t.logger, LogDebug, "link %x RTT %v (responder; keepalive %v)", p.DestHash[:4], rtt, LinkKeepaliveForRTT(rtt))
}

// errLRRTTBody is returned for an LRRTT plaintext that is not a single
// non-negative msgpack number.
var errLRRTTBody = errors.New("LRRTT body is not a msgpack float")

// parseMsgpackFloat decodes the LRRTT body: umsgpack.packb(rtt) of a
// Python float, i.e. 0xcb + float64 BE. float32 and positive fixint are
// accepted too, as the only other shapes a msgpack encoder could choose
// for a small non-negative number. Negative, NaN and infinite values
// are refused — the result feeds a time.Duration.
func parseMsgpackFloat(b []byte) (float64, error) {
	var v float64
	switch {
	case len(b) == 9 && b[0] == 0xcb:
		v = math.Float64frombits(binary.BigEndian.Uint64(b[1:]))
	case len(b) == 5 && b[0] == 0xca:
		v = float64(math.Float32frombits(binary.BigEndian.Uint32(b[1:])))
	case len(b) == 1 && b[0] <= 0x7f:
		v = float64(b[0])
	default:
		return 0, errLRRTTBody
	}
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0, errLRRTTBody
	}
	// Anything beyond KEEPALIVE_MAX_RTT already clamps the keepalive to
	// its maximum; bounding here just keeps the Duration conversion sane.
	if v > 3600 {
		v = 3600
	}
	return v, nil
}
