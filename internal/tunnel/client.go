package tunnel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"sync"
	"time"

	"github.com/hashicorp/yamux"
)

func (d *carrierDialer) connect(ctx context.Context, timeout time.Duration, p Packet) (net.Conn, Packet, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c, err := d.open(ctx)
	if err != nil {
		return nil, Packet{}, err
	}
	stop := context.AfterFunc(ctx, func() { c.SetDeadline(time.Now()) })
	defer stop()
	c.SetDeadline(time.Now().Add(timeout))
	challenge, err := receivePacket(c)
	if err != nil || challenge.Kind != "challenge" || len(challenge.Key) != 32 {
		c.Close()
		return nil, Packet{}, errors.New("invalid carrier challenge")
	}
	p.V = 1
	p.Key = joinProof(d.join.Key, challenge.Key, p)
	if err = sendPacket(c, p); err != nil {
		c.Close()
		return nil, Packet{}, err
	}
	reply, err := receivePacket(c)
	if err == nil {
		switch reply.Kind {
		case "ok":
			return c, reply, nil
		case "denied":
			err = errDenied
		case "busy":
			err = errActive
		default:
			err = errors.New("invalid carrier acknowledgement")
		}
	}
	c.Close()
	if errors.Is(err, io.ErrUnexpectedEOF) {
		err = io.EOF
	}
	return nil, Packet{}, err
}

func runClient(ctx context.Context, j Join) error { return clientLoop(ctx, j, nil) }
func clientLoop(ctx context.Context, j Join, ready func() error) error {
	if j.Transport == "gre" {
		return runGRE(ctx, j.GRELocal, j.GREPeer, j.IPv4Subnet, true, ready)
	}
	ctx, restart := restartContext(ctx)
	defer restart.cancel()
	joined := false
	var readyErr error
	backoff := 200 * time.Millisecond
	failures := 0
	var stats diagnostics
	for ctx.Err() == nil {
		start := time.Now()
		online, err := clientSessionReady(ctx, j, &stats, restart, func() error {
			if !joined && ready != nil {
				if readyErr = ready(); readyErr != nil {
					return readyErr
				}
			}
			joined = true
			return nil
		})
		if restart.restarting.Load() {
			return ErrRestart
		}
		if ctx.Err() != nil {
			return nil
		}
		if readyErr != nil {
			return readyErr
		}
		if errors.Is(err, errActive) && !joined {
			return io.EOF
		}
		if errors.Is(err, errDenied) {
			return err
		}
		if online || time.Since(start) > time.Minute {
			backoff = 200 * time.Millisecond
			failures = 0
		}
		failures++
		delay := backoff/2 + time.Duration(rand.Int64N(int64(backoff/2)))
		if failures == 1 || failures%10 == 0 {
			slog.Warn("client reconnect scheduled", "transport", j.Transport, "carrier", j.Carrier, "retry_in_ms", delay.Milliseconds(), "consecutive_failures", failures, "error", err)
		}
		select {
		case <-ctx.Done():
			if restart.restarting.Load() {
				return ErrRestart
			}
			return nil
		case <-time.After(delay):
		}
		backoff = min(2*backoff, 10*time.Second)
	}
	if restart.restarting.Load() {
		return ErrRestart
	}
	return nil
}

type clientState struct {
	ctx     context.Context
	join    Join
	dialer  *carrierDialer
	limits  Limits
	id      string
	ctrl    net.Conn
	writeMu sync.Mutex
	stats   *diagnostics
	workers sync.WaitGroup
	slots   chan struct{}
}

func (s *clientState) notify(p Packet) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.ctrl.SetWriteDeadline(time.Now().Add(s.limits.Write))
	err := sendPacket(s.ctrl, p)
	if err != nil {
		s.ctrl.SetReadDeadline(time.Now())
	}
	return err
}
func clientSession(parent context.Context, j Join, stats *diagnostics) (bool, error) {
	return clientSessionReady(parent, j, stats, nil, func() error { return nil })
}
func clientSessionReady(parent context.Context, j Join, stats *diagnostics, restart *restartState, ready func() error) (bool, error) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	dialer := newCarrierDialer(j)
	c, ack, err := dialer.connect(ctx, 10*time.Second, Packet{Kind: "control", Manage: true, ForwarderReports: true, TransparentUDP: true, IPv4: true, IPv4Lanes: ipv4LaneCount})
	if err != nil {
		return false, err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	l := ack.Limits
	if !l.valid() || len(ack.Session) != 22 {
		return false, errors.New("invalid session parameters")
	}
	st := &clientState{ctx: ctx, join: j, dialer: dialer, limits: l, id: ack.Session, ctrl: c, stats: stats, slots: make(chan struct{}, l.MaxFlows)}
	c.SetDeadline(time.Now().Add(l.Handshake))
	rules := make(map[uint16]Rule)
	for {
		p, err := receivePacket(c)
		if err != nil {
			return false, err
		}
		if p.Kind == "rules_end" {
			break
		}
		number := p.Rule.udpID()
		_, duplicate := rules[number]
		if p.Kind != "rule" || p.Rule.Network != "udp" || len(rules) >= 256 || number == 0 || duplicate || endpoint(p.Rule.Target, true) != nil {
			return false, errors.New("invalid UDP mapping")
		}
		rules[number] = p.Rule
	}
	data, _, err := dialer.connect(ctx, l.Handshake, Packet{Kind: "data", Session: st.id})
	if err != nil {
		return false, err
	}
	defer data.Close()
	data.SetDeadline(time.Time{})
	var mux *yamux.Session
	if j.Transport == "tcpmux" {
		mux, err = yamux.Server(data, muxConfig(l))
		if err != nil {
			return false, err
		}
		defer mux.Close()
	}
	defer func() { cancel(); data.SetDeadline(time.Now()); c.SetDeadline(time.Now()); st.workers.Wait() }()
	if ack.IPv4Subnet != "" {
		if ack.IPv4Lanes < 0 || ack.IPv4Lanes > ipv4LaneCount {
			return false, errors.New("invalid number of IPv4 carriers")
		}
		lanes := make([]net.Conn, 0, max(1, ack.IPv4Lanes))
		defer func() {
			for _, lane := range lanes {
				lane.Close()
			}
		}()
		for i := range cap(lanes) {
			wire, _, err := dialer.connect(ctx, l.Handshake, Packet{Kind: "ipv4", Session: st.id, IPv4Lane: i})
			if err != nil {
				return false, err
			}
			wire.SetDeadline(time.Time{})
			lanes = append(lanes, wire)
		}
		if err := startIPv4(ctx, cancel, lanes, ack.IPv4Subnet, true, l.Write, st.workers.Go); err != nil {
			return false, err
		}
	}
	if err = st.notify(Packet{Kind: "ready"}); err != nil {
		return false, err
	}
	var wire net.Conn = data
	if mux != nil {
		acceptCtx, stop := context.WithTimeout(ctx, l.Handshake)
		wire, err = mux.AcceptStreamWithContext(acceptCtx)
		stop()
		if err != nil {
			return false, err
		}
	}
	udp := newUDPClient(st, wire, rules)
	defer func() {
		cancel()
		for _, cap := range udp.captures {
			cap.close()
		}
	}()
	if err := udp.openCaptures(); err != nil {
		return false, fmt.Errorf("transparent UDP setup: %w", err)
	}
	st.workers.Go(udp.run)
	p, err := receivePacket(c)
	if err != nil {
		return false, err
	}
	if p.Kind != "ready" {
		return false, errors.New("server did not activate session")
	}
	if err := ready(); err != nil {
		return false, err
	}
	waiting := make(chan struct{}, min(l.MaxFlows, 128))
	var control *restartControl
	if ack.Manage {
		var detach func()
		control, detach = restart.attach(st.notify)
		defer detach()
	}
	slog.Info("joined server", "transport", j.Transport, "carrier", j.Carrier)
	defer slog.Info("server session disconnected", "transport", j.Transport, "carrier", j.Carrier)
	if mux != nil {
		st.workers.Go(func() {
			for {
				stream, err := mux.AcceptStreamWithContext(ctx)
				if err != nil {
					c.SetReadDeadline(time.Now())
					return
				}
				select {
				case st.slots <- struct{}{}:
					st.workers.Go(func() {
						defer func() { <-st.slots }()
						defer stream.Close()
						stream.SetDeadline(time.Now().Add(l.Pair))
						p, err := receivePacket(stream)
						if err == nil && p.Kind == "flow" {
							st.flow(p, stream)
						}
					})
				case <-ctx.Done():
					stream.Close()
					return
				}
			}
		})
	}
	st.workers.Go(func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				stats.report(j.Transport, "client", 0, len(udp.lane.queue), udp.queued())
			}
		}
	})
	for {
		c.SetReadDeadline(time.Now().Add(3 * l.Keepalive))
		p, err := receivePacket(c)
		if err != nil {
			return true, err
		}
		if ack.Manage && restart.receive(control, p) {
			if restart.restarting.Load() {
				return true, ErrRestart
			}
			continue
		}
		switch p.Kind {
		case "forwarder_status":
			if !ack.ForwarderReports {
				return true, errors.New("unexpected forwarder status")
			}
			slog.Info("remote forwarder", "role", "client", "name", j.Name, "network", p.Rule.Network,
				"listen", net.JoinHostPort(p.Rule.BindIP, p.Rule.Port), "target", p.Rule.Target, "listening", p.Listening, "proxy_v2", p.Rule.Proxy)
		case "rtt":
			slog.Info("tunnel connected", "role", "client", "name", j.Name, "rtt_us", p.RTTMicros)
		case "ping":
			if err = st.notify(Packet{Kind: "pong", ID: p.ID}); err != nil {
				return true, err
			}
		case "flow":
			if mux != nil || len(p.ID) != 22 {
				return true, errors.New("invalid flow request")
			}
			select {
			case st.slots <- struct{}{}:
				st.workers.Go(func() { defer func() { <-st.slots }(); st.flow(p, nil) })
			default:
				// The server can release its slot just before this side finishes
				// cleanup. Keep reading control messages while a bounded set waits.
				select {
				case waiting <- struct{}{}:
					st.workers.Go(func() {
						timer := time.NewTimer(l.Pair)
						defer timer.Stop()
						select {
						case st.slots <- struct{}{}:
							<-waiting
							defer func() { <-st.slots }()
							st.flow(p, nil)
						case <-ctx.Done():
							<-waiting
						case <-timer.C:
							<-waiting
						}
					})
				default:
					if err := st.notify(Packet{Kind: "failed", ID: p.ID, FailureStage: "flow_capacity"}); err != nil {
						return true, err
					}
				}
			}
		default:
			return true, errors.New("unknown control message")
		}
	}
}

func (s *clientState) flow(p Packet, wire net.Conn) {
	fail := func(stage string) {
		if wire != nil {
			sendPacket(wire, Packet{Kind: "failed"})
		} else if s.ctx.Err() == nil {
			s.notify(Packet{Kind: "failed", ID: p.ID, FailureStage: stage})
		}
	}
	if p.Rule.Network != "tcp" || endpoint(p.Rule.Target, true) != nil {
		fail("backend_rejected")
		return
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(s.ctx, s.limits.Pair)
	defer cancel()
	d := net.Dialer{Timeout: s.limits.Dial}
	local, err := d.DialContext(ctx, "tcp", p.Rule.Target)
	s.stats.dialed(start, p.Rule, s.join.Transport, err)
	if err != nil {
		fail("backend_rejected")
		return
	}
	defer local.Close()
	if wire == nil {
		wire, _, err = s.dialer.connect(ctx, s.limits.Pair, Packet{Kind: "data", Session: s.id, ID: p.ID})
		if err != nil {
			if s.ctx.Err() == nil {
				s.stats.tcpFailure("client", "data_carrier_pair", s.join.Transport, p.Rule, err)
				fail("data_carrier_pair")
			}
			return
		}
		defer wire.Close()
	} else if sendPacket(wire, Packet{Kind: "ok"}) != nil {
		return
	}
	wire.SetDeadline(time.Time{})
	relay(s.ctx, local.(*net.TCPConn), wire, s.limits.Write, s.limits.HalfCloseIdle, s.stats, p.Rule, s.join.Transport, "client_to_server", "client_to_backend")
}
