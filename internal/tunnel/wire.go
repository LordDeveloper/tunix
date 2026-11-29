package tunnel

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"

	"io"
	"log/slog"
	"net"

	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/hashicorp/yamux"
)

const maxMessage = 8192
const chunk = 32768
const maxDatagram = 65507

type Packet struct {
	IPv4Lanes        int    `json:"ipv4_lanes,omitempty"`
	IPv4Lane         int    `json:"ipv4_lane,omitempty"`
	IPv4             bool   `json:"ipv4,omitempty"`
	IPv4Subnet       string `json:"ipv4_subnet,omitempty"`
	TransparentUDP   bool   `json:"transparent_udp,omitempty"`
	FailureStage     string `json:"failure_stage,omitempty"`
	ForwarderReports bool   `json:"forwarder_reports,omitempty"`
	Listening        bool   `json:"listening,omitempty"`
	Manage           bool   `json:"manage,omitempty"`
	RTTMicros        int64  `json:"rtt_us,omitempty"`
	V                int    `json:"v,omitempty"`
	Kind             string `json:"kind"`
	Key              []byte `json:"key,omitempty"`
	Session          string `json:"session,omitempty"`
	ID               string `json:"id,omitempty"`
	Rule             Rule   `json:"rule,omitzero"`
	Limits           Limits `json:"limits,omitzero"`
}
type Limits struct {
	HalfCloseIdle                                    time.Duration `json:",omitempty"`
	Handshake, Pair, Dial, Write, Keepalive, UDPIdle time.Duration
	MaxFlows, MaxUDP                                 int
}

func (c Settings) limits() Limits {
	return Limits{c.HalfCloseIdle, c.Handshake, c.Pair, c.Dial, c.Write, c.Keepalive, c.UDPIdle, c.MaxFlows, c.MaxUDP}
}
func (l Limits) valid() bool {
	for _, v := range []time.Duration{l.Handshake, l.Pair, l.Dial, l.Write, l.Keepalive, l.UDPIdle} {
		if v < time.Millisecond || v > 24*time.Hour {
			return false
		}
	}
	return l.HalfCloseIdle >= 0 && l.HalfCloseIdle <= 24*time.Hour && l.MaxFlows >= 1 && l.MaxFlows <= 8192 && l.MaxUDP >= 1 && l.MaxUDP <= 8192
}

func sendPacket(w io.Writer, p Packet) error {
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	if len(b) > maxMessage {
		return errors.New("control message too large")
	}
	frame := make([]byte, 2+len(b))
	binary.BigEndian.PutUint16(frame, uint16(len(b)))
	copy(frame[2:], b)
	return writeAll(w, frame)
}
func receivePacket(r io.Reader) (Packet, error) {
	var p Packet
	var h [2]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return p, err
	}
	n := int(binary.BigEndian.Uint16(h[:]))
	if n == 0 || n > maxMessage {
		return p, errors.New("invalid control message size")
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return p, err
	}
	return p, json.Unmarshal(b, &p)
}
func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

type carrierDialer struct {
	join     Join
	security *tls.Config
}

func newCarrierDialer(j Join) *carrierDialer {
	return &carrierDialer{join: j, security: secureCarrier(j.Key, false)}

}

func (d *carrierDialer) open(ctx context.Context) (net.Conn, error) {
	j := d.join

	c, err := (&tls.Dialer{Config: d.security}).DialContext(ctx, "tcp", j.Endpoint)
	if err != nil {
		return nil, err
	}
	return &closingConn{Conn: c, beforeClose: traceTCP(c, j.Transport, j.Carrier, "client")}, nil
}

func muxConfig(l Limits) *yamux.Config {
	c := yamux.DefaultConfig()
	// Provide enough stream credit for high-bandwidth, long-RTT links.
	c.MaxStreamWindowSize = 8 << 20
	c.EnableKeepAlive = false
	c.ConnectionWriteTimeout = l.Write
	c.StreamOpenTimeout = l.Pair
	c.StreamCloseTimeout = l.Pair
	c.AcceptBacklog = min(l.MaxFlows+1, 1024)
	c.LogOutput = io.Discard
	return c
}

type diagnostics struct {
	warningMu                                                                          sync.Mutex
	warnings                                                                           map[warningKey]time.Time
	pairCount, pairNanos, pairFailures, dialCount, dialNanos, dialFailures, slowWrites atomic.Uint64
	controlHigh, udpSendHigh, udpDialHigh                                              atomic.Uint64
	offline, capacity, oversize, unavailable, udpTimeout, droppedTCP                   atomic.Uint64
	authRejected, sessionRejected                                                      atomic.Uint64
	associations                                                                       atomic.Int64
}

func queueHigh(mark *atomic.Uint64, n int) {
	size := uint64(n)
	for old := mark.Load(); size > old; old = mark.Load() {
		if mark.CompareAndSwap(old, size) {
			return
		}
	}
}
func (d *diagnostics) paired(start time.Time, r Rule, transport string) {
	elapsed := time.Since(start)
	d.pairCount.Add(1)
	d.pairNanos.Add(uint64(elapsed))
	slog.Debug("flow paired", "direction", "server_to_client", "transport", transport, "rule", r.Port, "pair_wait_ms", elapsed.Milliseconds())
}
func (d *diagnostics) dialed(start time.Time, r Rule, transport string, err error) {
	elapsed := time.Since(start)
	d.dialCount.Add(1)
	d.dialNanos.Add(uint64(elapsed))
	if err != nil {
		d.dialFailures.Add(1)
		if r.Network == "tcp" {
			d.tcpFailure("client", "backend_dial", transport, r, err)
		}
	}
	slog.Debug("backend dial", "direction", "client_to_backend", "transport", transport, "rule", r.Port, "network", r.Network, "backend_dial_ms", elapsed.Milliseconds(), "success", err == nil)
}
func (d *diagnostics) report(transport, direction string, control, udpSend, udpDial int) {
	slog.Info("tunnel counters", "transport", transport, "direction", direction,
		"control_queue_occupancy", control, "control_queue_high_water", d.controlHigh.Load(),
		"udp_send_queue_occupancy", udpSend, "udp_send_queue_high_water", d.udpSendHigh.Load(),
		"udp_dial_queue_occupancy", udpDial, "udp_dial_queue_high_water", d.udpDialHigh.Load(),
		"auth_rejected", d.authRejected.Load(), "session_rejected", d.sessionRejected.Load(), "pair_failures", d.pairFailures.Load(),
		"pair_count", d.pairCount.Load(), "pair_wait_total_ns", d.pairNanos.Load(), "backend_dial_count", d.dialCount.Load(),
		"backend_dial_total_ns", d.dialNanos.Load(), "backend_dial_failures", d.dialFailures.Load(),
		"slow_writes", d.slowWrites.Load(), "tcp_rejected", d.droppedTCP.Load(), "udp_associations", d.associations.Load(),
		"udp_idle_timeouts", d.udpTimeout.Load(), "udp_drop_offline", d.offline.Load(), "udp_drop_capacity", d.capacity.Load(),
		"udp_drop_oversize", d.oversize.Load(), "udp_drop_unavailable", d.unavailable.Load())
}
func timedWrite(c net.Conn, b []byte, timeout time.Duration, d *diagnostics, r Rule, transport, direction string) error {
	start := time.Now()
	c.SetWriteDeadline(start.Add(timeout))
	err := writeAll(c, b)
	if elapsed := time.Since(start); elapsed >= 50*time.Millisecond {
		d.slowWrites.Add(1)
		slog.Debug("slow write", "transport", transport, "network", r.Network, "rule", r.Port, "direction", direction, "write_ms", elapsed.Milliseconds(), "success", err == nil)
	}
	return err
}

var buffers = sync.Pool{New: func() any { b := make([]byte, chunk+2); return &b }}

func relay(ctx context.Context, local *net.TCPConn, wire net.Conn, timeout, halfCloseIdle time.Duration, d *diagnostics, r Rule, transport, outbound, inbound string) {
	stop := context.AfterFunc(ctx, func() { local.Close(); wire.SetReadDeadline(time.Now()); wire.Close() })
	defer stop()
	defer local.Close()
	defer wire.Close()
	var outboundBytes, inboundBytes int64
	var monitoring atomic.Bool
	var lastProgress atomic.Int64
	start := time.Now()
	progress := func() {
		if monitoring.Load() {
			lastProgress.Store(int64(time.Since(start)))
		}
	}
	role := "server"
	if outbound == "client_to_server" {
		role = "client"
	}
	done := make(chan error, 1)
	go func() {
		buf := buffers.Get().(*[]byte)
		defer buffers.Put(buf)
		b := *buf
		payload := b[2:]
		if transport == "tcpmux" {
			// Bound each turn on the shared mux writer so small flows can interleave.
			payload = b[2 : 16<<10]
		}
		for {
			n, err := local.Read(payload)
			if n > 0 {
				progress()
				outboundBytes += int64(n)
				binary.BigEndian.PutUint16(b, uint16(n))
				if e := timedWrite(wire, b[:n+2], timeout, d, r, transport, outbound); e != nil {
					done <- e
					return
				}
			}
			if err == io.EOF {
				b[0], b[1] = 0, 0
				done <- timedWrite(wire, b[:2], timeout, d, r, transport, outbound)
				return
			}
			if err != nil {
				done <- err
				return
			}
		}
	}()
	receive := make(chan error, 1)
	go func() {
		buf := buffers.Get().(*[]byte)
		defer buffers.Put(buf)
		b := *buf
		for {
			if _, err := io.ReadFull(wire, b[:2]); err != nil {
				receive <- err
				return
			}
			n := int(binary.BigEndian.Uint16(b))
			if n == 0 {
				err := local.CloseWrite()
				// Linux may already have completed this shutdown. Let the reader
				// drain buffered bytes or report the original peer reset.
				if errors.Is(err, syscall.ENOTCONN) {
					err = nil
				}
				receive <- err
				return
			}
			if n > chunk {
				receive <- errors.New("oversized stream frame")
				return
			}
			if _, err := io.ReadFull(wire, b[:n]); err != nil {
				receive <- err
				return
			}
			progress()
			inboundBytes += int64(n)
			if err := timedWrite(local, b[:n], timeout, d, r, transport, inbound); err != nil {
				receive <- err
				return
			}
		}
	}()
	var outgoing, incoming error
	var first error
	var stage string
	abort := func() {
		local.Close()
		wire.SetReadDeadline(time.Now())
		wire.Close()
	}
	awaitOther := func(firstErr error, other <-chan error) error {
		if firstErr != nil {
			abort()
			return <-other
		}
		if halfCloseIdle == 0 {
			return <-other
		}
		lastProgress.Store(int64(time.Since(start)))
		monitoring.Store(true)
		timer := time.NewTimer(halfCloseIdle)
		defer timer.Stop()
		for {
			select {
			case err := <-other:
				return err
			case <-timer.C:
				remaining := halfCloseIdle - (time.Since(start) - time.Duration(lastProgress.Load()))
				if remaining > 0 {
					timer.Reset(remaining)
					continue
				}
				abort()
				<-other
				first, stage = errors.New("remaining direction idle after TCP half-close"), "half_close_idle"
				return nil
			}
		}
	}
	select {
	case outgoing = <-done:
		first, stage = outgoing, "relay_outbound"
		incoming = awaitOther(outgoing, receive)
	case incoming = <-receive:
		first, stage = incoming, "relay_inbound"
		outgoing = awaitOther(incoming, done)
	}
	if first == nil {
		if outgoing != nil {
			first, stage = outgoing, "relay_outbound"
		} else if incoming != nil {
			first, stage = incoming, "relay_inbound"
		}
	}
	if ctx.Err() != nil {
		return
	}
	if first != nil {
		var socketErr *net.OpError
		if errors.As(first, &socketErr) && (errors.Is(first, syscall.ECONNRESET) || errors.Is(first, syscall.EPIPE)) {
			if socketErr.Source != nil && socketErr.Source.String() == local.LocalAddr().String() && socketErr.Addr != nil && socketErr.Addr.String() == local.RemoteAddr().String() {
				if role == "client" {
					stage = "backend_" + socketErr.Op
				} else {
					stage = "frontend_" + socketErr.Op
				}
			}
		}
		d.tcpFailure(role, stage, transport, r, first)
		return
	}
	if role == "client" && r.Proxy && outboundBytes == 0 && inboundBytes > 0 {
		d.tcpFailure(role, "backend_closed_without_reply", transport, r, nil)
	}
}

func joinProof(key, nonce []byte, p Packet) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(nonce)
	data, _ := json.Marshal(p)
	mac.Write(data)
	return mac.Sum(nil)
}
