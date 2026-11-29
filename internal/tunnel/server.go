package tunnel

import (
	"bytes"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"

	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/yamux"
)

type pending struct {
	until        time.Time
	failureStage string
	ready        chan struct{}
	wire         net.Conn
}
type serverSession struct {
	ctx              context.Context
	cancel           context.CancelFunc
	id               string
	online           atomic.Bool
	slots            chan struct{}
	control          chan Packet
	forwarderChanged chan struct{}
	mu               sync.Mutex
	data             net.Conn
	ipv4             []net.Conn
	mux              *yamux.Session
	pending          map[string]*pending
	udp              *udpServer
}
type server struct {
	restart   *restartState
	cfg       Settings
	join      Join
	security  *tls.Config
	carrier   net.Listener
	bound     []forwarder
	listening map[Rule]bool
	mu        sync.Mutex
	session   *serverSession
	workers   sync.WaitGroup
	stats     diagnostics
	handshake chan struct{}
	ctx       context.Context
	cancel    context.CancelFunc
}
type forwarder struct {
	rule Rule
	tcp  net.Listener
	udp  *publicUDP
}

func (f forwarder) close() {
	if f.tcp != nil {
		f.tcp.Close()
	}
	if f.udp != nil {
		f.udp.Close()
	}
}

func bindServer(c Settings) (*server, error) {
	j, _, err := identity(c)
	if err != nil {
		return nil, err
	}
	s := &server{listening: make(map[Rule]bool), cfg: c, join: j, security: secureCarrier(j.Key, true), handshake: make(chan struct{}, min(8192, c.MaxFlows+32))}
	host, _, _ := net.SplitHostPort(c.Listen)
	raw, err := net.Listen(listenNetwork("tcp", host), c.Listen)
	if err != nil {
		return nil, fmt.Errorf("bind carrier %s: %w", c.Listen, err)
	}
	s.carrier = &carrierListener{Listener: raw, slots: make(chan struct{}, c.MaxFlows+128), transport: c.Transport, carrier: defaultCarrier}
	for _, r := range c.Rules {
		f, err := bindForwarder(r)
		if err != nil {
			f.logBindFailure(err, time.Second)
		} else {
			f.logReady()
			s.listening[r] = true
		}
		s.bound = append(s.bound, f)
	}
	return s, nil
}

func bindForwarder(r Rule) (forwarder, error) {
	f := forwarder{rule: r}
	addr := net.JoinHostPort(r.BindIP, r.Port)
	network := listenNetwork(r.Network, r.BindIP)
	if r.Network == "tcp" {
		var err error
		f.tcp, err = net.Listen(network, addr)
		return f, err
	}
	if r.Transparent {
		socket := &publicUDP{packets: make(chan capturedUDP, udpQueue)}
		local, err := netip.ParseAddrPort(addr)
		if err != nil {
			return f, err
		}
		capture, err := captureUDP(local, false, func(peer netip.AddrPort, data []byte) bool {
			select {
			case socket.packets <- capturedUDP{peer, append([]byte(nil), data...)}:
			default:
			}
			return true
		})
		if err != nil {
			return f, err
		}
		socket.capture = capture
		f.udp = socket
		return f, nil
	}
	endpoint, err := net.ResolveUDPAddr(network, addr)
	if err != nil {
		return f, err
	}
	socket, err := net.ListenUDP(network, endpoint)
	if err != nil {
		return f, err
	}
	ip, _ := netip.ParseAddr(r.BindIP)
	f.udp, err = newPublicUDP(socket, network, ip.IsUnspecified())
	if err != nil {
		socket.Close()
		f.udp = nil
	}
	return f, err
}

func (f forwarder) logReady() {
	r := f.rule
	slog.Info("forwarder ready", "network", r.Network, "rule", net.JoinHostPort(r.BindIP, r.Port), "destination", r.Target, "proxy_v2", r.Proxy)
}

func (f forwarder) logBindFailure(err error, retry time.Duration) {
	r := f.rule
	slog.Warn("forwarder unavailable; will retry", "network", r.Network, "rule", net.JoinHostPort(r.BindIP, r.Port), "destination", r.Target, "retry_in_ms", retry.Milliseconds(), "error", err)
}

func (s *server) serveForwarder(f forwarder) {
	delay := time.Second
	lastWarning := time.Now()
	for {
		if f.tcp != nil || f.udp != nil {
			stop := context.AfterFunc(s.ctx, f.close)
			if f.tcp != nil {
				s.acceptTCP(f)
			} else {
				s.acceptUDP(f)
			}
			stop()
			f.close()
			if s.ctx.Err() != nil {
				return
			}
			s.setForwarderListening(f.rule, false)
			f = forwarder{rule: f.rule}
			delay = time.Second
		}
		timer := time.NewTimer(delay)
		select {
		case <-s.ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		if s.ctx.Err() != nil {
			return
		}
		var err error
		f, err = bindForwarder(f.rule)
		if err == nil {
			f.logReady()
			s.setForwarderListening(f.rule, true)
			continue
		}
		delay = min(delay*2, 30*time.Second)
		if time.Since(lastWarning) >= 30*time.Second {
			f.logBindFailure(err, delay)
			lastWarning = time.Now()
		}
	}
}

func (s *server) closeListeners() {
	s.carrier.Close()
	for _, f := range s.bound {
		f.close()
	}
}
func (s *server) start(ctx context.Context) {
	s.ctx, s.cancel = context.WithCancel(ctx)
	ctx = s.ctx
	s.launch(s.serveCarrier)
	for _, f := range s.bound {
		s.launch(func() { s.serveForwarder(f) })
	}
	s.launch(func() {
		tick := time.NewTicker(30 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				control, udpSend := 0, 0
				if session := s.active(); session != nil {
					control, udpSend = len(session.control), len(session.udp.lane.queue)
				}
				s.stats.report(s.cfg.Transport, "server", control, udpSend, 0)
			}
		}
	})
}
func (s *server) launch(fn func()) {
	s.workers.Add(1)
	go func() { defer s.workers.Done(); fn() }()
}
func (s *server) stop() {
	s.cancel()
	s.closeListeners()
	s.workers.Wait()
}

// Keep the listening socket and its backlog across temporary resource exhaustion.
func (s *server) accept(listener net.Listener) (net.Conn, error) {
	delay := 10 * time.Millisecond
	for {
		conn, err := listener.Accept()
		var temporary net.Error
		if err == nil || s.ctx.Err() != nil || !errors.As(err, &temporary) || !temporary.Temporary() {
			return conn, err
		}
		if delay == 10*time.Millisecond {
			slog.Warn("TCP accept waiting for resources", "listen", listener.Addr(), "error", err)
		}
		timer := time.NewTimer(delay)
		select {
		case <-s.ctx.Done():
			timer.Stop()
			return nil, s.ctx.Err()
		case <-timer.C:
		}
		delay = min(2*delay, time.Second)
	}
}

func (s *server) serveCarrier() {
	for {
		raw, err := s.accept(s.carrier)
		if err != nil {
			return
		}
		if !s.takeHandshake() {
			raw.Close()
			continue
		}
		s.launch(func() { s.handle(tls.Server(raw, s.security)) })
	}
}

func (s *server) takeHandshake() bool {
	select {
	case s.handshake <- struct{}{}:
		return true
	default:
		return false
	}
}
func (s *server) active() *serverSession {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.session != nil && s.session.online.Load() && s.session.ctx.Err() == nil {
		return s.session
	}
	return nil
}
func (s *server) handle(c net.Conn) {
	released := false
	release := func() {
		if !released {
			<-s.handshake
			released = true
		}
	}
	defer release()
	owned := true
	defer func() {
		if owned {
			c.Close()
		}
	}()
	stop := context.AfterFunc(s.ctx, func() { c.SetDeadline(time.Now()) })
	defer stop()
	c.SetDeadline(time.Now().Add(s.cfg.Handshake))
	nonce := randomBytes(32)
	if sendPacket(c, Packet{Kind: "challenge", Key: nonce}) != nil {
		return
	}
	p, err := receivePacket(c)
	if err != nil {
		return
	}
	proof := p.Key
	p.Key = nil
	if p.V != 1 || subtle.ConstantTimeCompare(proof, joinProof(s.join.Key, nonce, p)) != 1 {
		s.stats.authRejected.Add(1)
		sendPacket(c, Packet{Kind: "denied"})
		slog.Debug("carrier authentication rejected", "transport", s.cfg.Transport, "carrier", defaultCarrier)
		return
	}
	switch p.Kind {
	case "control":
		release()
		if s.cfg.IPv4Subnet != "" && !p.IPv4 {
			sendPacket(c, Packet{Kind: "upgrade_required"})
			return
		}
		if !p.TransparentUDP {
			for _, r := range s.cfg.Rules {
				if r.Transparent {
					slog.Warn("transparent UDP requires updated client")
					return
				}
			}
		}
		s.control(c, p.Manage, p.ForwarderReports, p.IPv4Lanes)
	case "data", "ipv4":
		s.mu.Lock()
		session := s.session
		s.mu.Unlock()
		if session == nil || p.Session != session.id || session.ctx.Err() != nil {
			return
		}
		if p.Kind == "ipv4" {
			session.mu.Lock()
			defer session.mu.Unlock()
			if s.cfg.IPv4Subnet != "" && session.ctx.Err() == nil && p.IPv4Lane >= 0 && p.IPv4Lane < len(session.ipv4) && session.ipv4[p.IPv4Lane] == nil && sendPacket(c, Packet{Kind: "ok"}) == nil {
				c.SetDeadline(time.Time{})
				session.ipv4[p.IPv4Lane] = c
				owned = false
			}
			return
		}
		if p.ID == "" {
			session.mu.Lock()
			if session.ctx.Err() != nil || session.data != nil {
				session.mu.Unlock()
				return
			}
			if sendPacket(c, Packet{Kind: "ok"}) != nil {
				session.mu.Unlock()
				return
			}
			c.SetDeadline(time.Time{})
			session.data = c
			owned = false
			session.mu.Unlock()
			return
		}
		if s.cfg.Transport == "tcp" {
			owned = !s.attach(session, p.ID, c)
		}
	}
}

func (s *server) control(c net.Conn, manage, reports bool, requestedLanes int) {
	ctx, cancel := context.WithCancel(s.ctx)
	session := &serverSession{ctx: ctx, cancel: cancel, id: randomID(), slots: make(chan struct{}, s.cfg.MaxFlows), control: make(chan Packet, min(s.cfg.MaxFlows, 128)), pending: make(map[string]*pending)}
	if s.cfg.IPv4Subnet != "" {
		session.ipv4 = make([]net.Conn, max(1, min(requestedLanes, ipv4LaneCount)))
	}
	if reports {
		session.forwarderChanged = make(chan struct{}, 1)
		session.forwarderChanged <- struct{}{}
	}
	s.mu.Lock()
	if s.session != nil {
		occupied := s.session.online.Load() && s.session.ctx.Err() == nil
		s.mu.Unlock()
		cancel()
		s.stats.sessionRejected.Add(1)
		if manage && occupied {
			sendPacket(c, Packet{Kind: "busy"})
		}
		slog.Debug("client session rejected", "reason", "active_session", "transport", s.cfg.Transport)
		return
	}
	s.session = session
	s.mu.Unlock()
	stopControl := context.AfterFunc(ctx, func() { c.Close() })
	defer stopControl()
	var ipv4Worker sync.WaitGroup
	defer func() {
		cancel()
		ipv4Worker.Wait()
		session.mu.Lock()
		for _, lane := range session.ipv4 {
			if lane != nil {
				lane.Close()
			}
		}
		if session.data != nil {
			session.data.Close()
		}
		session.mu.Unlock()
		if session.mux != nil {
			session.mux.Close()
		}
		s.mu.Lock()
		s.session = nil
		s.mu.Unlock()
		slog.Info("client session disconnected", "transport", s.cfg.Transport, "carrier", defaultCarrier)
	}()
	if sendPacket(c, Packet{Kind: "ok", IPv4Subnet: s.cfg.IPv4Subnet, IPv4Lanes: len(session.ipv4), Session: session.id, Limits: s.cfg.limits(), Manage: manage, ForwarderReports: reports}) != nil {
		return
	}
	for _, r := range s.cfg.Rules {
		if r.Network == "udp" && sendPacket(c, Packet{Kind: "rule", Rule: r}) != nil {
			return
		}
	}
	if sendPacket(c, Packet{Kind: "rules_end"}) != nil {
		return
	}
	p, err := receivePacket(c)
	if err != nil || p.Kind != "ready" {
		return
	}
	session.mu.Lock()
	data := session.data
	ipv4 := append([]net.Conn(nil), session.ipv4...)
	session.mu.Unlock()
	if s.cfg.IPv4Subnet != "" {
		for _, lane := range ipv4 {
			if lane == nil {
				return
			}
		}
		if err := startIPv4(ctx, cancel, ipv4, s.cfg.IPv4Subnet, false, s.cfg.Write, ipv4Worker.Go); err != nil {
			slog.Error("IPv4 setup failed", "error", err)
			return
		}
	}
	if data == nil {
		return
	}
	var wire net.Conn = data
	if s.cfg.Transport == "tcpmux" {
		session.mux, err = yamux.Client(data, muxConfig(s.cfg.limits()))
		if err != nil {
			return
		}
		wire, err = session.mux.Open()
		if err != nil {
			return
		}
	}

	session.udp = newUDPServer(s, session, wire)
	s.launch(session.udp.run)
	session.online.Store(true)
	slog.Info("client session established", "transport", s.cfg.Transport, "carrier", defaultCarrier)
	if sendPacket(c, Packet{Kind: "ready"}) != nil {
		return
	}
	var writeMu sync.Mutex
	send := func(p Packet) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		c.SetWriteDeadline(time.Now().Add(s.cfg.Write))
		return sendPacket(c, p)
	}
	var control *restartControl
	var started time.Time
	if manage {
		var detach func()
		control, detach = s.restart.attach(send)
		defer detach()
		started = time.Now()
		if err := send(Packet{Kind: "ping", ID: "initial"}); err != nil {
			return
		}
	}
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		defer cancel()
		for ctx.Err() == nil {
			c.SetReadDeadline(time.Now().Add(3 * s.cfg.Keepalive))
			p, err := receivePacket(c)
			if err != nil {
				if ctx.Err() == nil {
					slog.Warn("control connection lost", "role", "server", "name", s.cfg.Name, "error", err)
				}
				return
			}
			if manage && s.restart.receive(control, p) {
				continue
			}
			switch p.Kind {
			case "pong":
				if !started.IsZero() && p.ID == "initial" {
					rtt := time.Since(started).Microseconds()
					started = time.Time{}
					slog.Info("tunnel connected", "role", "server", "name", s.cfg.Name, "rtt_us", rtt)
					if err := send(Packet{Kind: "rtt", RTTMicros: rtt}); err != nil {
						return
					}
				}
			case "failed":
				s.rejectPair(session, p.ID, p.FailureStage)
			default:
				return
			}
		}
	}()
	defer func() { c.Close(); <-readerDone }()
	reported := make(map[Rule]bool)
	tick := time.NewTicker(s.cfg.Keepalive)
	defer tick.Stop()
	var batch bytes.Buffer
	for {
		var p Packet
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			p = Packet{Kind: "ping"}
		case p = <-session.control:
			// Drain only requests already available. The client can start
			// their independent dials from a single TLS write.
			batch.Reset()
			count := 1 + min(len(session.control), 31)
			for n := 0; n < count; n++ {
				if n > 0 {
					p = <-session.control
				}
				session.mu.Lock()
				pending := session.pending[p.ID]
				valid := pending != nil && time.Now().Before(pending.until)
				session.mu.Unlock()
				if valid {
					if err := sendPacket(&batch, p); err != nil {
						return
					}
				}
			}
			if batch.Len() > 0 {
				writeMu.Lock()
				c.SetWriteDeadline(time.Now().Add(s.cfg.Write))
				err := writeAll(c, batch.Bytes())
				writeMu.Unlock()
				if err != nil {
					return
				}
			}
			continue
		case <-session.forwarderChanged:
			if !s.reportForwarders(reported, send) {
				return
			}
			continue
		}
		if send(p) != nil {
			return
		}
	}
}

func (s *server) setForwarderListening(rule Rule, listening bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.listening[rule] = listening
	if s.session != nil && s.session.forwarderChanged != nil {
		select {
		case s.session.forwarderChanged <- struct{}{}:
		default:
		}
	}
}

func (s *server) reportForwarders(reported map[Rule]bool, send func(Packet) error) bool {
	s.mu.Lock()
	snapshot := make(map[Rule]bool, len(s.listening))
	for rule, listening := range s.listening {
		snapshot[rule] = listening
	}
	s.mu.Unlock()
	for _, rule := range s.cfg.Rules {
		listening := snapshot[rule]
		if previous, ok := reported[rule]; ok && previous == listening {
			continue
		}
		if err := send(Packet{Kind: "forwarder_status", Rule: rule, Listening: listening}); err != nil {
			return false
		}
		reported[rule] = listening
	}
	return true
}

func (s *server) acceptTCP(f forwarder) {
	for {
		c, err := s.accept(f.tcp)
		if err != nil {
			return
		}
		session := s.active()
		if session == nil {
			s.stats.droppedTCP.Add(1)
			s.stats.tcpFailure("server", "client_offline", s.cfg.Transport, f.rule, nil)
			c.Close()
			continue
		}
		timer := time.NewTimer(s.cfg.Pair)
		select {
		case session.slots <- struct{}{}:
			s.launch(func() { defer func() { <-session.slots }(); s.forwardTCP(session, f.rule, c) })
		case <-session.ctx.Done():
			c.Close()
		case <-timer.C:
			s.stats.droppedTCP.Add(1)
			s.stats.tcpFailure("server", "flow_capacity", s.cfg.Transport, f.rule, fmt.Errorf("all %d flow slots occupied for %s", cap(session.slots), s.cfg.Pair))
			c.Close()
		}
		timer.Stop()
	}
}

func (s *server) attach(session *serverSession, id string, c net.Conn) bool {
	session.mu.Lock()
	defer session.mu.Unlock()
	p := session.pending[id]
	if p == nil || session.ctx.Err() != nil || !time.Now().Before(p.until) {
		return false
	}
	// Do not hold the session lock across writes on untrusted sockets.
	delete(session.pending, id)
	p.wire = c
	close(p.ready)
	return true
}
func (s *server) rejectPair(session *serverSession, id, stage string) {
	session.mu.Lock()
	defer session.mu.Unlock()
	if p := session.pending[id]; p != nil {
		delete(session.pending, id)
		if stage != "data_carrier_pair" {
			stage = "backend_rejected"
		}
		p.failureStage = stage
		close(p.ready)
	}
}

func (s *server) forwardTCP(session *serverSession, r Rule, local net.Conn) {
	defer local.Close()
	start := time.Now()
	warn := func(stage string, err error) { s.stats.tcpFailure("server", stage, s.cfg.Transport, r, err) }
	paired := false
	defer func() {
		if !paired {
			s.stats.pairFailures.Add(1)
		}
	}()
	until := start.Add(s.cfg.Pair)
	var wire net.Conn
	if session.mux != nil {
		var err error
		wire, err = session.mux.Open()
		if err != nil {
			warn("mux_open", err)
			return
		}
		defer wire.Close()
		wire.SetDeadline(until)
		if err := sendPacket(wire, Packet{Kind: "flow", Rule: r}); err != nil {
			warn("pair_write", err)
			return
		}
	} else {
		id := randomID()
		p := &pending{until: until, ready: make(chan struct{})}
		session.mu.Lock()
		session.pending[id] = p
		session.mu.Unlock()
		defer func() { session.mu.Lock(); delete(session.pending, id); session.mu.Unlock() }()
		timer := time.NewTimer(time.Until(until))
		defer timer.Stop()
		select {
		case session.control <- Packet{Kind: "flow", ID: id, Rule: r}:
			queueHigh(&s.stats.controlHigh, len(session.control))
		case <-session.ctx.Done():
			return
		case <-timer.C:
			s.stats.droppedTCP.Add(1)
			warn("control_queue_timeout", fmt.Errorf("control queue capacity %d; pairing deadline %s expired", cap(session.control), s.cfg.Pair))
			return
		}
		select {
		case <-p.ready:
		case <-session.ctx.Done():
		case <-timer.C:
		}
		session.mu.Lock()
		delete(session.pending, id)
		wire = p.wire
		failureStage := p.failureStage
		session.mu.Unlock()
		if wire == nil {
			switch {
			case failureStage != "":
				warn(failureStage, nil)
			case session.ctx.Err() != nil:
				warn("session_closed_during_pair", session.ctx.Err())
			default:
				warn("pair_timeout", nil)
			}
			return
		}
		defer wire.Close()
		wire.SetDeadline(until)
	}
	if err := session.ctx.Err(); err != nil {
		return
	}
	// A dedicated carrier has already dialed; a mux stream reports its result here.
	if session.mux != nil {
		p, err := receivePacket(wire)
		if err != nil {
			warn("pair_response", err)
			return
		}
		if p.Kind != "ok" {
			warn("backend_rejected", nil)
			return
		}
	} else if err := sendPacket(wire, Packet{Kind: "ok"}); err != nil {
		warn("pair_ack", err)
		return
	}
	paired = true
	s.stats.paired(start, r, s.cfg.Transport)
	wire.SetDeadline(time.Time{})
	if r.Proxy {
		if err := timedWrite(wire, proxyFrame(local), s.cfg.Write, &s.stats, r, s.cfg.Transport, "server_to_client"); err != nil {
			warn("proxy_header_write", err)
			return
		}
	}
	relay(session.ctx, local.(*net.TCPConn), wire, s.cfg.Write, s.cfg.HalfCloseIdle, &s.stats, r, s.cfg.Transport, "server_to_client", "server_to_public")
}

func proxyFrame(c net.Conn) []byte {
	b := proxyHeader(c)
	return append([]byte{0, byte(len(b))}, b...)
}

func (s *server) acceptUDP(f forwarder) {
	b := make([]byte, maxDatagram+1)
	number := f.rule.udpID()
	for {
		n, src, dest, err := f.udp.read(b)
		if err != nil {
			return
		}
		if n > maxDatagram {
			s.stats.oversize.Add(1)
			continue
		}
		session := s.active()
		if session == nil {
			s.stats.offline.Add(1)
			continue
		}
		session.udp.send(f.udp, number, src, dest, b[:n])
	}
}

var errDenied = errors.New("join credential rejected")
