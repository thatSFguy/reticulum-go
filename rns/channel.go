package rns

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sync"
	"time"
)

// SPEC §6.8 — Channel: a continuous, bi-directional, message-typed
// stream over an established Link.
//
// Distinct from the other two things that ride a Link: §11
// REQUEST/RESPONSE is single-shot and client-server, §10 Resources are
// large and unidirectional. Channel messages are short, flow either way
// at any time, and carry an application-defined type the receiver
// dispatches on.
const (
	// ContextChannel is the link-DATA context byte for a Channel
	// message (§6.8).
	ContextChannel = 0x0E

	// ChannelHeaderLen is the fixed 6-byte prefix: msgtype, sequence
	// and length, each a big-endian uint16 (§6.8.1).
	ChannelHeaderLen = 6

	// SMTStreamData is the reserved system message type upstream uses
	// for its stream-over-channel implementation (§6.8.2). Application
	// types should stay in 0x0000..0xfeff to avoid colliding with
	// reserved ones.
	SMTStreamData = 0xff00

	// StreamHeaderLen is the extra 2-byte header a stream message
	// spends inside the channel payload (§6.8.2).
	StreamHeaderLen = 2

	// StreamIDMax is the largest stream id: the header spends 2 bits on
	// flags, leaving 14 for the id.
	StreamIDMax = 0x3fff
)

// ChannelMDU is the usable payload of one Channel message:
// link.mdu minus the §6.8.1 envelope.
const ChannelMDU = LinkMDU - ChannelHeaderLen

// StreamMaxDataLen is the stream payload per packet — the channel MDU
// less the stream's own 2-byte header.
//
// It is 423 bytes at the default MTU, not 417. Upstream's
// RawChannelWriter used to subtract the 6-byte channel envelope a
// SECOND time, having already accounted for it in Channel.mdu; RNS
// 1.5.0 fixed that (RNS/Buffer.py:230). The wire form did not change and
// both sizes interoperate — a smaller chunk is simply a smaller chunk —
// so this is a throughput figure, not a compatibility one.
const StreamMaxDataLen = ChannelMDU - StreamHeaderLen

var (
	// ErrChannelMessageTooLarge is returned when a payload exceeds what
	// one Channel message can carry.
	ErrChannelMessageTooLarge = errors.New("channel payload exceeds the channel MDU")
	// ErrChannelMalformed is returned for a body that is not a valid
	// §6.8.1 message.
	ErrChannelMalformed = errors.New("malformed channel message")
)

// ChannelMessage is one §6.8.1 message.
type ChannelMessage struct {
	// Type is the application-defined message type the receiver
	// dispatches on.
	Type uint16
	// Sequence is the per-direction counter, starting at 0 and wrapping
	// at 65536.
	Sequence uint16
	// Data is the payload.
	Data []byte
}

// PackChannelMessage encodes the §6.8.1 wire form:
//
//	msgtype(2) || sequence(2) || length(2) || data
//
// All three header fields are big-endian uint16 — Python's
// struct.pack(">HHH", ...). The result is the link DATA plaintext, which
// the caller Token-encrypts under the link's session key.
func PackChannelMessage(m ChannelMessage) ([]byte, error) {
	if len(m.Data) > ChannelMDU {
		return nil, fmt.Errorf("%w: %d bytes, limit is %d", ErrChannelMessageTooLarge, len(m.Data), ChannelMDU)
	}
	if len(m.Data) > 0xffff {
		return nil, fmt.Errorf("%w: payload does not fit the uint16 length field", ErrChannelMessageTooLarge)
	}
	out := make([]byte, ChannelHeaderLen+len(m.Data))
	binary.BigEndian.PutUint16(out[0:2], m.Type)
	binary.BigEndian.PutUint16(out[2:4], m.Sequence)
	binary.BigEndian.PutUint16(out[4:6], uint16(len(m.Data)))
	copy(out[ChannelHeaderLen:], m.Data)
	return out, nil
}

// ParseChannelMessage decodes a §6.8.1 body.
//
// The declared length must match what actually arrived. Trusting the
// header over the frame would let a peer describe a 65535-byte payload
// in a 10-byte packet and have the receiver read past it, or silently
// truncate a message whose header disagrees with its own body.
func ParseChannelMessage(body []byte) (ChannelMessage, error) {
	if len(body) < ChannelHeaderLen {
		return ChannelMessage{}, fmt.Errorf("%w: %d bytes, need at least %d", ErrChannelMalformed, len(body), ChannelHeaderLen)
	}
	declared := int(binary.BigEndian.Uint16(body[4:6]))
	payload := body[ChannelHeaderLen:]
	if declared != len(payload) {
		return ChannelMessage{}, fmt.Errorf("%w: header declares %d payload bytes, frame carries %d",
			ErrChannelMalformed, declared, len(payload))
	}
	return ChannelMessage{
		Type:     binary.BigEndian.Uint16(body[0:2]),
		Sequence: binary.BigEndian.Uint16(body[2:4]),
		Data:     append([]byte(nil), payload...),
	}, nil
}

// PackStreamHeader builds the 2-byte header a SMT_STREAM_DATA payload
// carries (§6.8.2, RNS/Buffer.py pack):
//
//	(stream_id & 0x3fff) | (0x8000 if eof) | (0x4000 if compressed)
func PackStreamHeader(streamID uint16, eof, compressed bool) ([]byte, error) {
	if streamID > StreamIDMax {
		return nil, fmt.Errorf("stream_id %d exceeds the 14-bit maximum %d", streamID, StreamIDMax)
	}
	v := streamID & StreamIDMax
	if eof {
		v |= 0x8000
	}
	if compressed {
		v |= 0x4000
	}
	out := make([]byte, StreamHeaderLen)
	binary.BigEndian.PutUint16(out, v)
	return out, nil
}

// ParseStreamHeader decodes the 2-byte stream header and returns the
// payload that follows it.
func ParseStreamHeader(payload []byte) (streamID uint16, eof, compressed bool, data []byte, err error) {
	if len(payload) < StreamHeaderLen {
		return 0, false, false, nil, fmt.Errorf("%w: stream payload is %d bytes, need at least %d",
			ErrChannelMalformed, len(payload), StreamHeaderLen)
	}
	v := binary.BigEndian.Uint16(payload[:StreamHeaderLen])
	return v & StreamIDMax, v&0x8000 != 0, v&0x4000 != 0, payload[StreamHeaderLen:], nil
}

// ChannelHandler receives one inbound message on a channel.
type ChannelHandler func(*Channel, ChannelMessage)

// SPEC §6.8.4 — Channel windowing and retransmission, mirrored from
// RNS/Channel.py (class Channel). The window counts envelopes sent but
// not yet proved; it starts at ChannelWindow, grows by one per proof up
// to a ceiling that is itself raised after sustained fast or medium
// RTTs, and shrinks by one per timeout.
const (
	ChannelWindow              = 2  // WINDOW, the initial window
	ChannelWindowMin           = 2  // WINDOW_MIN
	ChannelWindowMinLimitSlow  = 2  // WINDOW_MIN_LIMIT_SLOW
	ChannelWindowMinLimitMed   = 5  // WINDOW_MIN_LIMIT_MEDIUM
	ChannelWindowMinLimitFast  = 16 // WINDOW_MIN_LIMIT_FAST
	ChannelWindowMaxSlow       = 5  // WINDOW_MAX_SLOW
	ChannelWindowMaxMedium     = 12 // WINDOW_MAX_MEDIUM
	ChannelWindowMaxFast       = 48 // WINDOW_MAX_FAST
	ChannelWindowMax           = ChannelWindowMaxFast
	ChannelFastRateThreshold   = 10 // FAST_RATE_THRESHOLD
	ChannelWindowFlexibility   = 4  // WINDOW_FLEXIBILITY
	ChannelMaxTries            = 5  // _max_tries: transmissions before the link is torn down
	channelSeqModulus          = 0x10000
	channelSeqMax              = channelSeqModulus - 1
	channelRTTFast             = 180 * time.Millisecond  // RTT_FAST
	channelRTTMedium           = 750 * time.Millisecond  // RTT_MEDIUM
	channelRTTSlow             = 1450 * time.Millisecond // RTT_SLOW
	channelMinTimeoutRTTFactor = 25 * time.Millisecond   // the 0.025 floor in _get_packet_timeout_time
)

// channelFallbackRTT stands in for the link RTT in the retransmit
// timeout when it has not been measured — a responder link before the
// initiator's LRRTT, or a hand-built link. Upstream never meets this
// case (its Channel is only reachable on a link with an RTT); without
// a fallback the 25ms floor would retransmit almost at once.
const channelFallbackRTT = 500 * time.Millisecond

// ErrChannelNotReady mirrors upstream's ChannelException
// ME_LINK_NOT_READY: the window is full (as many envelopes are awaiting
// proof as the window allows), the link is not active, or the channel
// was shut down. Send does not block; wait for IsReadyToSend, or retry.
var ErrChannelNotReady = errors.New("channel not ready to send")

// channelEnvelope is one sent message awaiting its §6.5 proof.
type channelEnvelope struct {
	seq    uint16
	body   []byte // §6.8.1 plaintext; re-encrypted on every send
	tries  int
	hashes map[[32]byte]struct{} // every packet_hash it went out under
	sentAt time.Time
	to     time.Duration // current proof timeout, measured from sentAt
	timer  *time.Timer
	gen    int // bumped on every (re)arm so a stale timer fire is inert
	done   bool
}

// Channel is one link's message-typed stream, with upstream's reliable
// delivery (SPEC §6.8.4). Sequence numbers are per-direction: ours
// counts what we send, and the peer's counter is theirs — they are
// independent and MUST NOT be validated against each other.
type Channel struct {
	transport *Transport
	linkID    []byte

	mu       sync.Mutex
	outSeq   uint16
	handlers map[uint16]ChannelHandler
	fallback ChannelHandler
	closed   bool

	// TX side.
	txRing       []*channelEnvelope
	window       int
	windowMax    int
	windowMin    int
	windowFlex   int
	fastRounds   int
	mediumRounds int

	// RX side: next expected sequence and envelopes buffered ahead of it.
	rxNext uint16
	rxRing []ChannelMessage
}

// OpenChannel returns the Channel for a link, creating it on first use.
// The initial window follows the link's RTT at that moment, as
// upstream's Channel.__init__ does: a link slower than RTT_SLOW gets a
// fixed window of 1.
func (t *Transport) OpenChannel(linkID []byte) (*Channel, error) {
	l := t.linkManager.Get(linkID)
	if l == nil {
		return nil, fmt.Errorf("OpenChannel: unknown link_id %x", linkID)
	}
	rtt := l.RTT()
	key := hexOfBytes(linkID)
	t.channelMu.Lock()
	defer t.channelMu.Unlock()
	if t.channels == nil {
		t.channels = map[string]*Channel{}
	}
	if c, ok := t.channels[key]; ok {
		return c, nil
	}
	c := &Channel{
		transport:  t,
		linkID:     append([]byte(nil), linkID...),
		handlers:   map[uint16]ChannelHandler{},
		window:     ChannelWindow,
		windowMax:  ChannelWindowMaxSlow,
		windowMin:  ChannelWindowMin,
		windowFlex: ChannelWindowFlexibility,
	}
	if rtt > channelRTTSlow {
		c.window, c.windowMax, c.windowMin, c.windowFlex = 1, 1, 1, 1
	}
	t.channels[key] = c
	return c, nil
}

// CloseChannel forgets a link's channel and its handlers, and abandons
// any envelope still awaiting proof (no further retransmits). The link
// itself is left open. A link's channel is also closed when the link
// is torn down.
func (t *Transport) CloseChannel(linkID []byte) {
	t.channelMu.Lock()
	c := t.channels[hexOfBytes(linkID)]
	delete(t.channels, hexOfBytes(linkID))
	t.channelMu.Unlock()
	if c != nil {
		c.shutdown()
	}
}

func (t *Transport) channelFor(linkID []byte) *Channel {
	t.channelMu.Lock()
	defer t.channelMu.Unlock()
	return t.channels[hexOfBytes(linkID)]
}

// shutdown stops every retransmit timer and empties both rings
// (upstream's _shutdown / _clear_rings).
func (c *Channel) shutdown() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	for _, e := range c.txRing {
		e.done = true
		if e.timer != nil {
			e.timer.Stop()
		}
	}
	c.txRing = nil
	c.rxRing = nil
}

// Handle registers a handler for one message type, replacing any
// previous one. A nil handler removes it.
func (c *Channel) Handle(msgType uint16, h ChannelHandler) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if h == nil {
		delete(c.handlers, msgType)
		return
	}
	c.handlers[msgType] = h
}

// HandleDefault registers a handler for types with no specific one.
// Without it, an unregistered type is dropped — matching upstream, whose
// message_factories dict simply has no entry.
func (c *Channel) HandleDefault(h ChannelHandler) {
	c.mu.Lock()
	c.fallback = h
	c.mu.Unlock()
}

// IsReadyToSend reports whether Send would accept a message now: the
// link is active and fewer envelopes await proof than the window
// allows (upstream's Channel.is_ready_to_send).
func (c *Channel) IsReadyToSend() bool {
	l := c.transport.linkManager.Get(c.linkID)
	if l == nil || !l.IsActive() {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.closed && len(c.txRing) < c.window
}

// Window returns the current send window — how many envelopes may
// await proof at once.
func (c *Channel) Window() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.window
}

// Outstanding returns how many sent envelopes still await their proof.
func (c *Channel) Outstanding() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.txRing)
}

// Send emits one message, assigning the next outbound sequence number,
// and tracks it until the peer proves it (SPEC §6.8.4): an unproved
// envelope is re-encrypted and resent on each timeout, and after
// ChannelMaxTries transmissions the whole link is torn down, as
// upstream does.
//
// Send never blocks. When the window is full it returns
// ErrChannelNotReady without consuming a sequence number — upstream's
// send raises ME_LINK_NOT_READY in the same case. Callers that want to
// queue should wait on IsReadyToSend.
func (c *Channel) Send(msgType uint16, data []byte) (uint16, error) {
	link := c.transport.linkManager.Get(c.linkID)
	if link == nil {
		return 0, fmt.Errorf("channel send: unknown link_id %x", c.linkID)
	}
	link.mu.Lock()
	state := link.State
	link.mu.Unlock()
	if state != LinkActive {
		return 0, fmt.Errorf("%w: link is %s, want active", ErrChannelNotReady, state)
	}

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, fmt.Errorf("%w: channel closed", ErrChannelNotReady)
	}
	if len(c.txRing) >= c.window {
		n, w := len(c.txRing), c.window
		c.mu.Unlock()
		return 0, fmt.Errorf("%w: %d envelopes awaiting proof, window is %d", ErrChannelNotReady, n, w)
	}
	seq := c.outSeq
	body, err := PackChannelMessage(ChannelMessage{Type: msgType, Sequence: seq, Data: data})
	if err != nil {
		c.mu.Unlock()
		return 0, err
	}
	c.outSeq++ // wraps at 65536 by construction (§6.8.1)
	env := &channelEnvelope{seq: seq, body: body, hashes: map[[32]byte]struct{}{}}
	c.txRing = append(c.txRing, env)
	c.mu.Unlock()

	if err := c.transmit(env); err != nil {
		// Upstream restores _next_sequence when the outlet did not
		// transmit, so the peer never sees a gap.
		c.mu.Lock()
		c.removeLocked(env)
		if c.outSeq == seq+1 {
			c.outSeq = seq
		}
		c.mu.Unlock()
		return 0, err
	}
	return seq, nil
}

// SendStream emits a SMT_STREAM_DATA message carrying one chunk.
func (c *Channel) SendStream(streamID uint16, data []byte, eof bool) (uint16, error) {
	if len(data) > StreamMaxDataLen {
		return 0, fmt.Errorf("%w: stream chunk is %d bytes, limit is %d",
			ErrChannelMessageTooLarge, len(data), StreamMaxDataLen)
	}
	header, err := PackStreamHeader(streamID, eof, false)
	if err != nil {
		return 0, err
	}
	return c.Send(SMTStreamData, append(header, data...))
}

// linkRTT is the RTT the timeout and window rules read, live, as
// upstream reads outlet.rtt on every use.
func (c *Channel) linkRTT() time.Duration {
	if l := c.transport.linkManager.Get(c.linkID); l != nil {
		return l.RTT()
	}
	return 0
}

// packetTimeout is upstream's _get_packet_timeout_time:
// 1.5^(tries−1) × max(rtt × 2.5, 0.025) × (len(tx_ring) + 1.5).
// Caller holds c.mu.
func (c *Channel) packetTimeoutLocked(tries int, rtt time.Duration) time.Duration {
	if rtt <= 0 {
		rtt = channelFallbackRTT
	}
	base := time.Duration(float64(rtt) * 2.5)
	if base < channelMinTimeoutRTTFactor {
		base = channelMinTimeoutRTTFactor
	}
	return time.Duration(math.Pow(1.5, float64(tries-1)) * float64(base) * (float64(len(c.txRing)) + 1.5))
}

// transmit (re)sends an envelope. It returns an error only when no
// packet could be built, never for a broadcast failure (see below).
// Each attempt is a fresh link DATA packet, context CHANNEL, encrypted
// anew (upstream's Packet.resend re-packs, so each
// attempt has its own IV and packet_hash). The hash is registered
// before the broadcast so a fast proof cannot be missed, and every
// earlier hash stays registered — a late proof of an earlier attempt
// still settles the envelope.
func (c *Channel) transmit(env *channelEnvelope) error {
	link := c.transport.linkManager.Get(c.linkID)
	if link == nil {
		return fmt.Errorf("%w: link %x is gone", ErrChannelNotReady, c.linkID)
	}
	link.mu.Lock()
	state := link.State
	signing, encryption := link.Signing, link.Encryption
	rtt := link.rtt
	link.mu.Unlock()
	if state != LinkActive {
		return fmt.Errorf("%w: link is %s, want active", ErrChannelNotReady, state)
	}
	pkt, err := BuildLinkDataPacket(c.linkID, signing, encryption, env.body)
	if err != nil {
		return err
	}
	pkt.Context = ContextChannel
	hashable, err := pkt.HashablePart()
	if err != nil {
		return err
	}
	h := sha256SumLen32(hashable)

	c.mu.Lock()
	if c.closed || env.done {
		c.mu.Unlock()
		return fmt.Errorf("%w: channel closed", ErrChannelNotReady)
	}
	env.hashes[h] = struct{}{}
	env.tries++
	env.sentAt = time.Now()
	c.armLocked(env, c.packetTimeoutLocked(env.tries, rtt))
	// _update_packet_timeouts: a longer ring lengthens every
	// outstanding envelope's timeout; never shortens one.
	for _, e := range c.txRing {
		if e == env || e.done {
			continue
		}
		if to := c.packetTimeoutLocked(e.tries, rtt); to > e.to {
			c.armLocked(e, to)
		}
	}
	c.mu.Unlock()

	// A broadcast failure is not a send failure: the envelope is armed
	// and stays in the ring, so the retransmit timer retries it, and
	// only ChannelMaxTries unproved transmissions end the link.
	// Reporting it to Send's caller instead would roll back a sequence
	// number that may already have reached the peer on another
	// interface — the next message would reuse it and be dropped there
	// as a duplicate.
	if err := c.transport.Broadcast(pkt); err != nil {
		logAt(c.transport.logger, LogWarn, "channel send of envelope %d on link %x: %v (will retry)", env.seq, c.linkID[:4], err)
	}
	return nil
}

// armLocked (re)starts an envelope's proof timer for timeout `to`,
// measured from its last transmission. Caller holds c.mu.
func (c *Channel) armLocked(env *channelEnvelope, to time.Duration) {
	env.to = to
	env.gen++
	gen := env.gen
	if env.timer != nil {
		env.timer.Stop()
	}
	wait := time.Until(env.sentAt.Add(to))
	if wait < 0 {
		wait = 0
	}
	env.timer = time.AfterFunc(wait, func() { c.onTimeout(env, gen) })
}

// onTimeout is upstream's _packet_timeout: resend and shrink the
// window, or — after ChannelMaxTries transmissions — tear the link
// down (RNS/Channel.py:459-476, outlet.timed_out → link.teardown()).
func (c *Channel) onTimeout(env *channelEnvelope, gen int) {
	c.mu.Lock()
	if env.done || env.gen != gen || c.closed {
		c.mu.Unlock()
		return
	}
	if env.tries >= ChannelMaxTries {
		c.mu.Unlock()
		logAt(c.transport.logger, LogError, "channel on link %x: envelope %d unproved after %d tries, tearing down link (SPEC §6.8.4)",
			c.linkID[:4], env.seq, env.tries)
		c.transport.CloseChannel(c.linkID)
		// upstream's timed_out() is link.teardown(): a deliberate local
		// close, reported by role (§6.7.4), and the peer is told.
		c.transport.TeardownLink(c.linkID)
		return
	}
	if c.window > c.windowMin {
		c.window--
		if c.windowMax > c.windowMin+c.windowFlex {
			c.windowMax--
		}
	}
	c.mu.Unlock()
	if err := c.transmit(env); err != nil {
		logAt(c.transport.logger, LogInfo, "channel resend of envelope %d on link %x: %v", env.seq, c.linkID[:4], err)
	}
}

// removeLocked drops an envelope from the TX ring and stops its timer.
// Caller holds c.mu.
func (c *Channel) removeLocked(env *channelEnvelope) bool {
	env.done = true
	if env.timer != nil {
		env.timer.Stop()
	}
	for i, e := range c.txRing {
		if e == env {
			c.txRing = append(c.txRing[:i], c.txRing[i+1:]...)
			return true
		}
	}
	return false
}

// packetDelivered settles the envelope whose packet_hash a verified
// link proof names, and grows the window (upstream's _packet_tx_op on
// delivery). Returns false if no envelope on this channel went out
// under that hash — the proof is for something else.
func (c *Channel) packetDelivered(packetHash []byte) bool {
	if len(packetHash) != 32 {
		return false
	}
	var h [32]byte
	copy(h[:], packetHash)
	rtt := c.linkRTT()

	c.mu.Lock()
	defer c.mu.Unlock()
	var env *channelEnvelope
	for _, e := range c.txRing {
		if _, ok := e.hashes[h]; ok {
			env = e
			break
		}
	}
	if env == nil || !c.removeLocked(env) {
		return false
	}
	if c.window < c.windowMax {
		c.window++
	}
	if rtt != 0 {
		if rtt > channelRTTFast {
			c.fastRounds = 0
			if rtt > channelRTTMedium {
				c.mediumRounds = 0
			} else {
				c.mediumRounds++
				if c.windowMax < ChannelWindowMaxMedium && c.mediumRounds == ChannelFastRateThreshold {
					c.windowMax = ChannelWindowMaxMedium
					c.windowMin = ChannelWindowMinLimitMed
				}
			}
		} else {
			c.fastRounds++
			if c.windowMax < ChannelWindowMaxFast && c.fastRounds == ChannelFastRateThreshold {
				c.windowMax = ChannelWindowMaxFast
				c.windowMin = ChannelWindowMinLimitFast
			}
		}
	}
	return true
}

// dispatch delivers an inbound message to its handler.
//
// A message with no handler (and no default) still consumes its
// sequence number: it is dropped AFTER the receive window advanced
// past it. Upstream instead raises ME_NOT_REGISTERED inside _receive
// before the envelope is buffered, so its next-expected sequence never
// moves and every later message on that channel is lost. That is a
// receiver-local behaviour with nothing on the wire to match, and
// copying it would let one unknown message type silence a channel.
func (c *Channel) dispatch(m ChannelMessage) {
	c.mu.Lock()
	h, ok := c.handlers[m.Type]
	if !ok {
		h = c.fallback
	}
	c.mu.Unlock()
	if h != nil {
		h(c, m)
	}
}

// receive applies upstream's receive window (RNS/Channel.py _receive,
// :357-391) and returns the messages now deliverable, in order:
//
//   - behind the next expected sequence (allowing for the 16-bit wrap)
//     — a duplicate of something already delivered — is dropped;
//   - more than ChannelWindowMax ahead is dropped;
//   - otherwise it is buffered (once) and every contiguous envelope from
//     the next expected sequence on is released.
//
// The receiver never asks for a retransmit: the packet was already
// proved, and the sender's own timeout fills any gap.
func (c *Channel) receive(m ChannelMessage) []ChannelMessage {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	seq, next := int(m.Sequence), int(c.rxNext)
	if seq < next {
		overflow := (next + ChannelWindowMax) % channelSeqModulus
		if overflow >= next || seq > overflow {
			return nil
		}
	} else if seq > next+ChannelWindowMax {
		return nil
	}

	// _emplace_envelope: dedup, then sorted insert where a sequence
	// that has wrapped past 0 sorts after the ones still below 65536.
	inserted := false
	for i, e := range c.rxRing {
		if int(e.Sequence) == seq {
			return nil
		}
		if seq < int(e.Sequence) && !(next-seq > channelSeqMax/2) {
			c.rxRing = append(c.rxRing[:i], append([]ChannelMessage{m}, c.rxRing[i:]...)...)
			inserted = true
			break
		}
	}
	if !inserted {
		c.rxRing = append(c.rxRing, m)
	}

	var ready []ChannelMessage
	for {
		idx := -1
		for i, e := range c.rxRing {
			if e.Sequence == c.rxNext {
				idx = i
				break
			}
		}
		if idx < 0 {
			break
		}
		ready = append(ready, c.rxRing[idx])
		c.rxRing = append(c.rxRing[:idx], c.rxRing[idx+1:]...)
		c.rxNext++ // wraps at 65536
	}
	return ready
}

// handleChannel routes an inbound §6.8 message: decrypt, PROVE, then
// order and dispatch.
//
// The proof comes before the channel looks at the sequence, whatever
// the destination's proof strategy (SPEC §6.8.4, RNS/Link.py:1269-1277),
// so the sender sees an envelope as delivered even if we then drop it
// as a duplicate or out of window. Without the proof an upstream sender
// resends every message until its fifth try and then tears the link
// down.
func (t *Transport) handleChannel(p *Packet) {
	l := t.linkManager.Get(p.DestHash)
	if l == nil {
		logAt(t.logger, LogInfo, "channel: unknown link_id %x", p.DestHash)
		return
	}
	l.mu.Lock()
	signing, encryption := l.Signing, l.Encryption
	active := l.State == LinkActive
	l.mu.Unlock()
	if !active {
		return
	}

	c := t.channelFor(p.DestHash)
	if c == nil {
		// No channel opened on this link, so nothing is listening.
		// Upstream behaves the same way, and does not prove the packet
		// either (RNS/Link.py:1270-1271): a Channel exists only once the
		// application asks for one.
		logAt(t.logger, LogInfo, "channel packet on link %x with no channel open", p.DestHash[:4])
		return
	}

	plaintext, err := LinkTokenDecrypt(p.Data, signing, encryption)
	if err != nil {
		logAt(t.logger, LogInfo, "channel decrypt: %v", err)
		return
	}
	l.NoteInboundTraffic()
	t.proveLinkPacket(l, p)

	m, err := ParseChannelMessage(plaintext)
	if err != nil {
		logAt(t.logger, LogInfo, "channel parse: %v", err)
		return
	}
	for _, ready := range c.receive(m) {
		c.dispatch(ready)
	}
}

func hexOfBytes(b []byte) string {
	const d = "0123456789abcdef"
	out := make([]byte, 0, len(b)*2)
	for _, c := range b {
		out = append(out, d[c>>4], d[c&0x0f])
	}
	return string(out)
}
