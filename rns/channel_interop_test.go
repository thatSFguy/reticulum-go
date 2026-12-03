//go:build interop_python && unix

package rns

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// These tests run a live upstream RNS peer (testdata/channel_interop_peer.py)
// over TCP and check, against the real implementation rather than our
// reading of it:
//
//   - SPEC §6.8.4: upstream's Channel.send to a Go link resolves its
//     PacketReceipt on the FIRST try — we prove CHANNEL packets, promptly
//     enough for upstream's RTT-scaled proof timeout — and our
//     Channel.Send to upstream is proved after exactly one transmission;
//   - SPEC §6.7.1/§6.7.2: after the link idles past upstream's
//     stale_time (2 × its RTT-derived keepalive, 10s on loopback) plus
//     the 5s grace, nobody has torn it down: as initiator our pings keep
//     an upstream responder alive, and as responder our pongs keep an
//     upstream initiator alive.
//
// Run with:
//
//	LXMF_INTEROP_PYTHON=/path/to/venv/bin/python \
//	  go test -tags interop_python ./rns/ -run ChannelInterop -v
//
// The venv needs rns (validated at rns==1.6.2). Each test idles ~18s.
// Skipped, not failed, when no interpreter is configured.

// countingIface wraps an Interface and counts outbound CHANNEL packets.
type countingIface struct {
	Interface
	channelTx atomic.Int32
}

func (c *countingIface) Send(b []byte) error {
	if p, err := ParsePacket(b); err == nil && p.PacketType == PacketData && p.Context == ContextChannel {
		c.channelTx.Add(1)
	}
	return c.Interface.Send(b)
}

type pyResult struct {
	Error           string  `json:"error"`
	RX              string  `json:"rx"`
	ReplyDelivered  bool    `json:"reply_delivered"`
	ReplyTries      int     `json:"reply_tries"`
	SecondRX        bool    `json:"second_rx"`
	SentDelivered   bool    `json:"sent_delivered"`
	SentTries       int     `json:"sent_tries"`
	SecondDelivered bool    `json:"second_delivered"`
	SecondTries     int     `json:"second_tries"`
	StatusAfterIdle *int    `json:"status_after_idle"`
	ClosedReason    *int    `json:"closed_reason"`
	LinkRTT         float64 `json:"link_rtt"`
	LinkKeepalive   float64 `json:"link_keepalive"`
}

type pyPeer struct {
	dest   chan string
	ready  chan struct{}
	result chan pyResult
	logMu  sync.Mutex
	log    []string
}

// startPyPeer launches the upstream peer and returns it with a Go
// Transport already connected to it over TCP and running.
func startPyPeer(t *testing.T, args func(port int) []string) (*pyPeer, *Transport, *countingIface) {
	t.Helper()
	python := os.Getenv("LXMF_INTEROP_PYTHON")
	if python == "" {
		t.Skip("set LXMF_INTEROP_PYTHON to a venv with rns==1.6.2")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	script, _ := filepath.Abs(filepath.Join("testdata", "channel_interop_peer.py"))
	cmd := exec.Command(python, append([]string{"-I", script}, args(port)...)...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	// Own process group: RNS forks worker processes, and killing only
	// the interpreter would leak them still bound to the TCP port.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	peer := &pyPeer{dest: make(chan string, 1), ready: make(chan struct{}, 1), result: make(chan pyResult, 1)}
	t.Cleanup(func() {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		_ = cmd.Wait()
		if t.Failed() {
			peer.logMu.Lock()
			for _, l := range peer.log {
				t.Logf("py: %s", l)
			}
			peer.logMu.Unlock()
		}
	})
	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			line := sc.Text()
			var v struct {
				Dest   string    `json:"dest"`
				Ready  bool      `json:"ready"`
				Result *pyResult `json:"result"`
			}
			if !strings.HasPrefix(line, "{") || json.Unmarshal([]byte(line), &v) != nil {
				peer.logMu.Lock()
				peer.log = append(peer.log, line)
				peer.logMu.Unlock()
				continue
			}
			switch {
			case v.Dest != "":
				peer.dest <- v.Dest
			case v.Ready:
				peer.ready <- struct{}{}
			case v.Result != nil:
				peer.result <- *v.Result
			}
		}
	}()

	var client *TCPClient
	for i := 0; i < 200; i++ {
		if client, err = DialTCP(fmt.Sprintf("127.0.0.1:%d", port), time.Second); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("dial python peer: %v", err)
	}
	iface := &countingIface{Interface: client}
	tp := NewTransport(noopLogger{})
	tp.AddInterface(iface)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go tp.Run(ctx)
	go tp.RunLinkSweeper(ctx)
	return peer, tp, iface
}

func (p *pyPeer) awaitResult(t *testing.T) pyResult {
	t.Helper()
	select {
	case res := <-p.result:
		t.Logf("python: %+v", res)
		if res.Error != "" {
			t.Fatalf("python peer: %s", res.Error)
		}
		return res
	case <-time.After(60 * time.Second):
		t.Fatal("no result from the python peer")
	}
	return pyResult{}
}

// stringLog collects channel payloads from a handler goroutine.
type stringLog struct {
	mu  sync.Mutex
	got []string
}

func (s *stringLog) add(v string) {
	s.mu.Lock()
	s.got = append(s.got, v)
	s.mu.Unlock()
}

func (s *stringLog) has(v string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, g := range s.got {
		if g == v {
			return true
		}
	}
	return false
}

// Go initiates; upstream responds.
func TestChannelInteropGoInitiator(t *testing.T) {
	peer, tp, iface := startPyPeer(t, func(port int) []string { return []string{"serve", fmt.Sprint(port)} })
	var destHex string
	select {
	case destHex = <-peer.dest:
	case <-time.After(20 * time.Second):
		t.Fatal("python peer did not start")
	}
	dest, _ := hex.DecodeString(destHex)

	if !waitUntil(t, 20*time.Second, func() bool { return tp.Recall(dest) != nil }) {
		t.Fatal("no announce from the python peer")
	}
	link, err := tp.acquireLinkTo(dest, time.Now().Add(15*time.Second))
	if err != nil {
		t.Fatalf("link: %v", err)
	}
	t.Logf("link up, RTT %v, keepalive %v", link.RTT(), link.Keepalive())
	ch, err := tp.OpenChannel(link.ID)
	if err != nil {
		t.Fatal(err)
	}
	var got stringLog
	ch.Handle(0x0101, func(_ *Channel, m ChannelMessage) { got.add(string(m.Data)) })

	// Give upstream a moment to process the LRRTT and open its channel
	// in link_established before our first CHANNEL packet arrives.
	time.Sleep(300 * time.Millisecond)
	if _, err := ch.Send(0x0101, []byte("ping-from-go")); err != nil {
		t.Fatalf("Send: %v", err)
	}
	if !waitUntil(t, 5*time.Second, func() bool { return ch.Outstanding() == 0 }) {
		t.Fatal("upstream never proved our CHANNEL packet")
	}
	if n := iface.channelTx.Load(); n != 1 {
		t.Errorf("our envelope took %d transmissions to be proved, want 1", n)
	}
	if !waitUntil(t, 5*time.Second, func() bool { return got.has("pong-from-python") }) {
		t.Fatal("no reply from upstream")
	}

	// Idle past upstream's stale_time + grace. Without RTT-derived
	// keepalives an upstream responder closes the link at ~15s here.
	idle := 2*LinkKeepaliveForRTT(link.RTT()) + LinkStaleGrace + 3*time.Second
	t.Logf("idling %v", idle)
	time.Sleep(idle)
	if !link.IsActive() {
		t.Fatal("link closed while idle — upstream tore it down")
	}
	if _, err := ch.Send(0x0101, []byte("still-there")); err != nil {
		t.Fatalf("second Send: %v", err)
	}

	res := peer.awaitResult(t)
	if res.RX != "ping-from-go" {
		t.Errorf("upstream received %q", res.RX)
	}
	if !res.ReplyDelivered || res.ReplyTries != 1 {
		t.Errorf("upstream Channel.send to Go: delivered=%v after %d tries, want delivered on the first try",
			res.ReplyDelivered, res.ReplyTries)
	}
	if res.ClosedReason != nil {
		t.Errorf("upstream closed the link (reason 0x%02x)", *res.ClosedReason)
	}
	if !res.SecondRX {
		t.Error("upstream did not receive the post-idle message")
	}
}

// Upstream initiates; Go responds. Exercises our LRRTT handling, our
// proofs signed as responder, and the responder pong (SPEC §6.7.1).
func TestChannelInteropGoResponder(t *testing.T) {
	id, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	fullName := FullName("gointerop", "channel")
	destHash := id.DestinationHashFor(fullName)
	peer, tp, iface := startPyPeer(t, func(port int) []string {
		return []string{"dial", fmt.Sprint(port), hex.EncodeToString(destHash)}
	})
	select {
	case <-peer.ready:
	case <-time.After(20 * time.Second):
		t.Fatal("python peer did not start")
	}
	if err := tp.RegisterLocal(&LocalDestination{DestHash: destHash, Identity: id, OnPacket: func(*Packet) {}}); err != nil {
		t.Fatal(err)
	}

	var got stringLog
	var link *Link
	var ch *Channel
	// Announce until upstream links to us, opening the Channel as soon
	// as the responder link appears (upstream waits 1s before sending).
	if !waitUntil(t, 30*time.Second, func() bool {
		if l := tp.linkManager.firstLink(); l != nil {
			link = l
			return true
		}
		if ann, err := BuildAnnounce(id, fullName, nil, nil); err == nil {
			_ = tp.Broadcast(ann)
		}
		time.Sleep(200 * time.Millisecond)
		return false
	}) {
		select {
		case r := <-peer.result:
			t.Fatalf("upstream never linked to us; python: %+v", r)
		default:
			t.Fatal("upstream never linked to us")
		}
	}
	ch, err = tp.OpenChannel(link.ID)
	if err != nil {
		t.Fatal(err)
	}
	ch.Handle(0x0101, func(c *Channel, m ChannelMessage) {
		got.add(string(m.Data))
		if string(m.Data) == "ping-from-python" {
			go func() {
				if _, err := c.Send(0x0101, []byte("pong-from-go")); err != nil {
					t.Errorf("reply: %v", err)
				}
			}()
		}
	})

	res := peer.awaitResult(t)
	t.Logf("responder RTT %v, keepalive %v", link.RTT(), link.Keepalive())
	if !got.has("ping-from-python") || !got.has("still-there") {
		t.Errorf("Go responder received %v", got.got)
	}
	if !res.SentDelivered || res.SentTries != 1 {
		t.Errorf("upstream initiator Channel.send: delivered=%v after %d tries, want first try", res.SentDelivered, res.SentTries)
	}
	if res.RX != "pong-from-go" {
		t.Errorf("upstream received %q", res.RX)
	}
	if n := iface.channelTx.Load(); n != 1 {
		t.Errorf("our reply took %d transmissions, want 1", n)
	}
	if res.StatusAfterIdle == nil || *res.StatusAfterIdle != 2 /* Link.ACTIVE */ {
		t.Errorf("upstream initiator's link after idling past stale_time: status %v, want ACTIVE (2)", res.StatusAfterIdle)
	}
	if !res.SecondDelivered || res.SecondTries != 1 {
		t.Errorf("post-idle send: delivered=%v after %d tries", res.SecondDelivered, res.SecondTries)
	}
}

// firstLink returns any link in the table (test helper).
func (lm *LinkManager) firstLink() *Link {
	lm.mu.Lock()
	defer lm.mu.Unlock()
	for _, l := range lm.links {
		return l
	}
	return nil
}
