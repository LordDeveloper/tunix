package tunnel

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const udpHeader = 12 // Two-byte payload size, two-byte rule port, eight-byte association ID.
const udpQueue = 256

type datagram struct {
	port uint16
	id   uint64
	body []byte
}
type udpLane struct {
	wire      net.Conn
	queue     chan datagram
	stats     *diagnostics
	limits    Limits
	transport string
	direction string
}

func newUDPLane(w net.Conn, stats *diagnostics, l Limits, transport, direction string) *udpLane {
	return &udpLane{wire: w, queue: make(chan datagram, udpQueue), stats: stats, limits: l, transport: transport, direction: direction}
}
func (l *udpLane) send(port uint16, id uint64, b []byte) {
	if len(l.queue) == cap(l.queue) {
		l.stats.capacity.Add(1)
		return
	}
	p := datagram{port: port, id: id, body: append([]byte(nil), b...)}
	select {
	case l.queue <- p:
		queueHigh(&l.stats.udpSendHigh, len(l.queue))
	default:
		l.stats.capacity.Add(1)
	}
}
func (l *udpLane) run(ctx context.Context, receive func(datagram), sweep func(), failed func()) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { l.wire.SetReadDeadline(time.Now()); l.wire.Close() })
	defer stop()
	defer l.wire.Close()
	var workers sync.WaitGroup
	workers.Go(func() {
		defer cancel()
		buf := make([]byte, udpHeader+maxDatagram)
		for {
			select {
			case <-ctx.Done():
				return
			case p := <-l.queue:
				binary.BigEndian.PutUint16(buf, uint16(len(p.body)))
				binary.BigEndian.PutUint16(buf[2:], p.port)
				binary.BigEndian.PutUint64(buf[4:], p.id)
				copy(buf[udpHeader:], p.body)
				if err := timedWrite(l.wire, buf[:udpHeader+len(p.body)], l.limits.Write, l.stats, Rule{Network: "udp", Port: strconv.Itoa(int(p.port))}, l.transport, l.direction); err != nil {
					return
				}
			}
		}
	})
	workers.Go(func() {
		interval := max(time.Millisecond, min(time.Second, l.limits.UDPIdle/2))
		tick := time.NewTicker(interval)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				sweep()
			}
		}
	})
	b := make([]byte, maxDatagram)
	var h [udpHeader]byte
	for ctx.Err() == nil {
		if _, err := io.ReadFull(l.wire, h[:]); err != nil {
			break
		}
		n := int(binary.BigEndian.Uint16(h[:]))
		if n > maxDatagram {
			l.stats.oversize.Add(1)
			break
		}
		if _, err := io.ReadFull(l.wire, b[:n]); err != nil {
			break
		}
		receive(datagram{port: binary.BigEndian.Uint16(h[2:]), id: binary.BigEndian.Uint64(h[4:]), body: b[:n]})
	}
	cancel()
	failed()
	workers.Wait()
}

type sourceKey struct {
	port uint16
	addr netip.AddrPort
	dest udpDestination
}
type sourceAssociation struct {
	id     uint64
	socket *publicUDP
	key    sourceKey
	last   time.Time
}
type udpServer struct {
	lane     *udpLane
	session  *serverSession
	mu       sync.Mutex
	next     uint64
	bySource map[sourceKey]*sourceAssociation
	byID     map[uint64]*sourceAssociation
}

func newUDPServer(s *server, session *serverSession, wire net.Conn) *udpServer {
	return &udpServer{session: session, lane: newUDPLane(wire, &s.stats, s.cfg.limits(), s.cfg.Transport, "server_to_client"),
		bySource: make(map[sourceKey]*sourceAssociation), byID: make(map[uint64]*sourceAssociation)}
}
func (u *udpServer) send(socket *publicUDP, port uint16, src netip.AddrPort, dest udpDestination, b []byte) {
	key := sourceKey{port, src, dest}
	u.mu.Lock()
	if u.session.ctx.Err() != nil {
		u.mu.Unlock()
		u.lane.stats.offline.Add(1)
		return
	}
	a := u.bySource[key]
	if a == nil {
		if len(u.byID) >= u.lane.limits.MaxUDP {
			u.mu.Unlock()
			u.lane.stats.capacity.Add(1)
			return
		}
		u.next++
		id := u.next
		if socket.capture != nil {
			id = peerID(port, src)
		} else if id>>48 != 0 {
			u.mu.Unlock()
			u.lane.stats.capacity.Add(1)
			return
		}
		a = &sourceAssociation{id: id, socket: socket, key: key}
		u.bySource[key], u.byID[a.id] = a, a
		u.lane.stats.associations.Add(1)
	}
	a.socket = socket
	a.last = time.Now()
	u.mu.Unlock()
	u.lane.send(port, a.id, b)
}
func (u *udpServer) receive(p datagram) {
	u.mu.Lock()
	a := u.byID[p.id]
	if a == nil || a.key.port != p.port {
		u.mu.Unlock()
		u.lane.stats.unavailable.Add(1)
		return
	}
	a.last = time.Now()
	socket, key := a.socket, a.key
	u.mu.Unlock()
	if err := socket.reply(p.body, key.addr, key.dest); err != nil {
		u.lane.stats.unavailable.Add(1)
	}
}

func (u *udpServer) sweep() {
	u.mu.Lock()
	defer u.mu.Unlock()
	for id, a := range u.byID {
		if time.Since(a.last) >= u.lane.limits.UDPIdle {
			delete(u.byID, id)
			delete(u.bySource, a.key)
			u.lane.stats.associations.Add(-1)
			u.lane.stats.udpTimeout.Add(1)
		}
	}
}
func (u *udpServer) run() {
	u.lane.run(u.session.ctx, u.receive, u.sweep, u.session.cancel)
	u.mu.Lock()
	u.lane.stats.associations.Add(-int64(len(u.byID)))
	clear(u.byID)
	clear(u.bySource)
	u.mu.Unlock()
}

type backendAssociation struct {
	last   atomic.Int64
	socket *net.UDPConn
	port   uint16
}
type udpClient struct {
	lane         *udpLane
	client       *clientState
	rules        map[uint16]Rule
	mu           sync.Mutex
	associations map[uint64]*backendAssociation
	workers      sync.WaitGroup
	captures     map[uint16]*packetCapture
	jobs         []chan datagram
}

func newUDPClient(s *clientState, wire net.Conn, rules map[uint16]Rule) *udpClient {
	u := &udpClient{client: s, lane: newUDPLane(wire, s.stats, s.limits, s.join.Transport, "client_to_server"),
		rules: rules, associations: make(map[uint64]*backendAssociation)}
	workerCount := min(max(4, runtime.GOMAXPROCS(0)), 32)
	u.jobs = make([]chan datagram, workerCount)
	for i := range u.jobs {
		u.jobs[i] = make(chan datagram, udpQueue/workerCount)
	}
	return u
}

func (u *udpClient) queued() int {
	n := 0
	for _, queue := range u.jobs {
		n += len(queue)
	}
	return n
}

func (u *udpClient) receive(p datagram) {
	// Stable worker assignment preserves order for each association while other
	// clients can proceed independently of a slow destination.
	queue := u.jobs[p.id%uint64(len(u.jobs))]
	if len(queue) == cap(queue) {
		u.lane.stats.capacity.Add(1)
		return
	}
	p.body = append([]byte(nil), p.body...)
	select {
	case queue <- p:
		queueHigh(&u.lane.stats.udpDialHigh, u.queued())
	default:
		u.lane.stats.capacity.Add(1)
	}
}

func (u *udpClient) deliver(ctx context.Context, p datagram) {
	rule, ok := u.rules[p.port]
	if !ok || p.id == 0 || (!rule.Transparent && p.id>>48 != 0) {
		u.lane.stats.unavailable.Add(1)
		return
	}
	u.mu.Lock()
	a := u.associations[p.id]
	if a == nil && len(u.associations) >= u.client.limits.MaxUDP {
		u.mu.Unlock()
		u.lane.stats.capacity.Add(1)
		return
	}
	u.mu.Unlock()
	if cap := u.captures[p.port]; cap != nil {
		peer := idPeer(p.id)
		if uint16(p.id>>48) != p.port || !peer.Addr().IsGlobalUnicast() || peer.Port() == 0 || peer.Addr() == cap.local.Addr() {
			u.lane.stats.unavailable.Add(1)
			return
		}
		u.mu.Lock()
		if a == nil {
			if len(u.associations) >= u.client.limits.MaxUDP {
				u.mu.Unlock()
				u.lane.stats.capacity.Add(1)
				return
			}
			a = &backendAssociation{port: p.port}
			u.associations[p.id] = a
			u.lane.stats.associations.Add(1)
		}
		a.last.Store(time.Now().UnixNano())
		u.mu.Unlock()
		if err := cap.send(peer, cap.local, p.body); err != nil {
			u.lane.stats.unavailable.Add(1)
		}
		return
	}
	if a == nil {
		start := time.Now()
		d := net.Dialer{Timeout: u.client.limits.Dial}
		conn, err := d.DialContext(ctx, "udp", rule.Target)
		u.lane.stats.dialed(start, rule, u.client.join.Transport, err)
		if err != nil {
			u.lane.stats.unavailable.Add(1)
			return
		}
		a = &backendAssociation{socket: conn.(*net.UDPConn), port: p.port}
		a.last.Store(time.Now().UnixNano())
		u.mu.Lock()
		if len(u.associations) >= u.client.limits.MaxUDP {
			u.mu.Unlock()
			if a.socket != nil {
				a.socket.Close()
			}
			u.lane.stats.capacity.Add(1)
			return
		}
		u.associations[p.id] = a
		u.lane.stats.associations.Add(1)
		u.mu.Unlock()
		u.workers.Go(func() { u.replies(p.id, a) })
	}
	if a.port != p.port {
		u.lane.stats.unavailable.Add(1)
		return
	}
	a.last.Store(time.Now().UnixNano())
	a.socket.SetWriteDeadline(time.Now().Add(u.client.limits.Write))
	if _, err := a.socket.Write(p.body); err != nil {
		u.lane.stats.unavailable.Add(1)
	}
}
func (u *udpClient) replies(id uint64, a *backendAssociation) {
	// One reusable read buffer per active reply, with a small stack footprint while idle.
	b := make([]byte, maxDatagram+1)
	defer u.remove(id, a)
	for {
		n, err := a.socket.Read(b)
		if err != nil {
			if errors.Is(err, syscall.ECONNREFUSED) {
				u.lane.stats.unavailable.Add(1)
				continue // Preserve the translated source port through transient ICMP errors.
			}
			if !errors.Is(err, net.ErrClosed) {
				u.lane.stats.unavailable.Add(1)
			}
			return
		}
		if n > maxDatagram {
			u.lane.stats.oversize.Add(1)
			continue
		}
		a.last.Store(time.Now().UnixNano())
		u.lane.send(a.port, id, b[:n])
	}
}
func (u *udpClient) remove(id uint64, a *backendAssociation) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.associations[id] == a {
		delete(u.associations, id)
		u.lane.stats.associations.Add(-1)
		if a.socket != nil {
			a.socket.Close()
		}
	}
}
func (u *udpClient) sweep() {
	u.mu.Lock()
	defer u.mu.Unlock()
	for id, a := range u.associations {
		if time.Since(time.Unix(0, a.last.Load())) >= u.client.limits.UDPIdle {
			delete(u.associations, id)
			u.lane.stats.associations.Add(-1)
			u.lane.stats.udpTimeout.Add(1)
			if a.socket != nil {
				a.socket.Close()
			}
		}
	}
}
func (u *udpClient) run() {
	var jobs sync.WaitGroup
	jobCtx, stop := context.WithCancel(u.client.ctx)
	defer stop()
	for _, queue := range u.jobs {
		jobs.Go(func() {
			for jobCtx.Err() == nil {
				select {
				case <-jobCtx.Done():
					return
				case job := <-queue:
					u.deliver(jobCtx, job)
				}
			}
		})
	}

	u.lane.run(u.client.ctx, u.receive, u.sweep, func() {
		stop()
		u.client.ctrl.SetReadDeadline(time.Now())
	})
	jobs.Wait()
	u.mu.Lock()
	for _, a := range u.associations {
		if a.socket != nil {
			a.socket.Close()
		}
	}
	u.mu.Unlock()
	u.workers.Wait()
}

func peerID(rule uint16, peer netip.AddrPort) uint64 {
	ip := peer.Addr().As4()
	return uint64(rule)<<48 | uint64(binary.BigEndian.Uint32(ip[:]))<<16 | uint64(peer.Port())
}
func idPeer(id uint64) netip.AddrPort {
	var ip [4]byte
	binary.BigEndian.PutUint32(ip[:], uint32(id>>16))
	return netip.AddrPortFrom(netip.AddrFrom4(ip), uint16(id))
}
func (u *udpClient) openCaptures() error {
	u.captures = make(map[uint16]*packetCapture)
	for port, rule := range u.rules {
		if !rule.Transparent {
			continue
		}
		local, err := netip.ParseAddrPort(rule.Target)
		if err != nil {
			return err
		}
		cap, err := captureUDP(local, true, func(peer netip.AddrPort, data []byte) bool {
			id := peerID(port, peer)
			u.mu.Lock()
			a := u.associations[id]
			if a != nil {
				a.last.Store(time.Now().UnixNano())
			}
			u.mu.Unlock()
			if a == nil {
				return false
			}
			u.lane.send(port, id, data)
			return true
		})
		if err != nil {
			return err
		}
		u.captures[port] = cap
	}
	return nil
}
