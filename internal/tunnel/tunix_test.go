package tunnel

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"

	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func freePort(t testing.TB) string {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return fmt.Sprint(l.Addr().(*net.TCPAddr).Port)
}
func fixture(t testing.TB, transport, carrier string, mappings ...string) Settings {
	t.Helper()
	p := freePort(t)
	raw := fmt.Sprintf("listen: 127.0.0.1:%s\nadvertise: 127.0.0.1:%s\ntransport: %s\ncarrier:\n  type: %s\nkeepalive: 100ms\nudp_idle: 300ms\nforwarders:\n", p, p, transport, carrier)
	for _, entry := range mappings {
		raw += fmt.Sprintf("  - %q\n", entry)
	}
	cfg, err := parseConfig(strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	cfg.CertDir = t.TempDir() + "/certificates"
	return cfg
}

func TestConfig(t *testing.T) {
	cases := map[string]Rule{
		"tcp://15400=15041?pp=1":                 {Network: "tcp", Port: "15400", BindIP: "0.0.0.0", Target: "0.0.0.0:15041", Proxy: true},
		"udp://1234":                             {Network: "udp", Port: "1234", BindIP: "0.0.0.0", Target: "0.0.0.0:1234"},
		"1234=4321":                              {Network: "tcp", Port: "1234", BindIP: "0.0.0.0", Target: "0.0.0.0:4321"},
		"tcp://500=[::1]:501?pp=0":               {Network: "tcp", Port: "500", BindIP: "0.0.0.0", Target: "[::1]:501"},
		"udp://127.0.0.2:1234=127.0.0.1:4321":    {Network: "udp", Port: "1234", BindIP: "127.0.0.2", Target: "127.0.0.1:4321"},
		"tcp://[::1]:15400=10.0.0.20:15041?pp=1": {Network: "tcp", Port: "15400", BindIP: "::1", Target: "10.0.0.20:15041", Proxy: true},
	}

	for input, want := range cases {
		got, err := parseRule(input)
		if err != nil || got != want {
			t.Errorf("%s: got %+v, %v", input, got, err)
		}
	}
	for _, input := range []string{"tcp://0", "tcp://65536", "udp://4?pp=1", "tcp://4?pp=1&pp=0", "tcp://4?other=1", "tcp://4=::1:5", "tcp://4=", "tcp://4=bad..host:5", "tcp://4?", "http://4"} {
		if _, err := parseRule(input); err == nil {
			t.Errorf("accepted %s", input)
		}
	}
	raw := "listen: 0.0.0.0:4443\nadvertise: example.com:443\ntransport: tcpmux\ncarrier:\n  type: wss\nforwarders: [tcp://500, udp://500]\n"
	cfg, err := parseConfig(strings.NewReader(raw))
	if err != nil || cfg.Carrier.Type != "tls" || cfg.Carrier.Path != "" || cfg.UDPIdle != 3*time.Minute {
		t.Fatalf("unexpected config: %+v, %v", cfg, err)
	}
	for _, bad := range []string{raw + "bogus: true\n", raw + "---\nfoo: bar\n", strings.Replace(raw, "example.com", "0.0.0.0", 1), strings.Replace(raw, "udp://500", "tcp://0500", 1), strings.Replace(raw, "  type: wss", "  type: wss\n  unknown: 1", 1), strings.Replace(raw, "tcpmux", "quic", 1), strings.Replace(raw, "type: wss", "type: https", 1)} {
		if _, err := parseConfig(strings.NewReader(bad)); err == nil {
			t.Errorf("accepted config %q", bad)
		}
	}
}

func startFixture(t testing.TB, cfg Settings) *server {
	t.Helper()
	srv, err := bindServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	srv.start(ctx)
	t.Cleanup(func() { cancel(); waitDone(t, srv.stop) })
	return srv
}
func waitDone(t testing.TB, stop func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); stop() }()
	select {
	case <-done:
	case <-time.After(6 * time.Second):
		t.Fatal("cleanup timed out")
	}
}
func eventually(t testing.TB, valid func() bool) {
	t.Helper()
	until := time.Now().Add(5 * time.Second)
	for !valid() {
		if time.Now().After(until) {
			t.Fatal("condition timed out")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
func startClient(t testing.TB, srv *server) (context.CancelFunc, <-chan error) {
	t.Helper()
	j, err := decodeJoin(srv.join.link())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { var d diagnostics; _, err := clientSession(ctx, j, &d); done <- err; close(done) }()
	t.Cleanup(func() { cancel(); waitDone(t, func() { <-done }) })
	eventually(t, func() bool { return srv.active() != nil })
	return cancel, done
}

func tcpBackend(t testing.TB, fn func(*net.TCPConn)) string {
	t.Helper()
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			c, err := l.AcceptTCP()
			if err != nil {
				return
			}
			wg.Go(func() { defer c.Close(); c.SetDeadline(time.Now().Add(15 * time.Second)); fn(c) })
		}
	})
	t.Cleanup(func() { l.Close(); waitDone(t, wg.Wait) })
	return l.Addr().String()
}
func udpBackend(t testing.TB, label byte) string {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		var b [65508]byte
		b[0] = label
		for {
			n, a, err := c.ReadFromUDP(b[1:])
			if err != nil {
				return
			}
			c.WriteToUDP(b[:n+1], a)
		}
	}()
	t.Cleanup(func() { c.Close(); <-done })
	return c.LocalAddr().String()
}

func TestTransportMatrix(t *testing.T) {
	for _, transport := range []string{"tcp", "tcpmux"} {
		for _, carrier := range []string{"tls", "wss"} {
			t.Run(transport+"/"+carrier, func(t *testing.T) {
				echo := tcpBackend(t, func(c *net.TCPConn) {
					b, err := io.ReadAll(c)
					if err == nil {
						c.Write(b)
					}
				})
				proxy := tcpBackend(t, func(c *net.TCPConn) {
					b, err := io.ReadAll(c)
					if err == nil {
						c.Write(b)
					}
				})
				udp1, udp2 := udpBackend(t, 'A'), udpBackend(t, 'B')
				ep, pp, up := freePort(t), freePort(t), freePort(t)
				cfg := fixture(t, transport, carrier, "tcp://"+ep+"="+echo, "tcp://"+pp+"="+proxy+"?pp=1", "udp://"+ep+"="+udp1, "udp://"+up+"="+udp2)
				srv := startFixture(t, cfg)
				// Forwarding fails promptly before authentication.
				offline, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", ep), time.Second)
				if err != nil {
					t.Fatal(err)
				}
				offline.SetReadDeadline(time.Now().Add(time.Second))
				_, err = offline.Read(make([]byte, 1))
				offline.Close()
				if err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatalf("offline TCP: %v", err)
				}
				bad := srv.join
				bad.Key = randomBytes(32)
				if c, _, err := newCarrierDialer(bad).connect(context.Background(), time.Second, Packet{Kind: "control"}); !errors.Is(err, errDenied) {
					if c != nil {
						c.Close()
					}
					t.Fatalf("wrong key: %v", err)
				}
				bad = srv.join
				bad.Pin = randomBytes(32)
				if c, _, err := newCarrierDialer(bad).connect(context.Background(), time.Second, Packet{Kind: "control"}); err == nil {
					c.Close()
					t.Fatal("accepted wrong certificate pin")
				}
				cancel, done := startClient(t, srv)
				if c, _, err := newCarrierDialer(srv.join).connect(context.Background(), time.Second, Packet{Kind: "control"}); !errors.Is(err, io.EOF) {
					if c != nil {
						c.Close()
					}
					t.Fatalf("second session: %v", err)
				}
				var flows sync.WaitGroup
				for n := range 32 {
					flows.Go(func() {
						payload := bytes.Repeat([]byte{byte(n), 3, 5, 7}, 8193)
						got, _, err := request(ep, payload)
						if err != nil || !bytes.Equal(got, payload) {
							t.Errorf("flow %d: size %d, %v", n, len(got), err)
						}
					})
				}
				flows.Wait()
				payload := []byte("original payload")
				got, source, err := request(pp, payload)
				sig := []byte{13, 10, 13, 10, 0, 13, 10, 'Q', 'U', 'I', 'T', 10, 0x21, 0x11, 0, 12, 127, 0, 0, 1, 127, 0, 0, 1}
				if err != nil || len(got) != 28+len(payload) || !bytes.Equal(got[:24], sig) || int(binary.BigEndian.Uint16(got[24:])) != source || !bytes.Equal(got[28:], payload) {
					t.Fatalf("PROXY payload %x: %v", got, err)
				}
				var clients []*net.UDPConn
				for range 6 {
					c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
					if err != nil {
						t.Fatal(err)
					}
					defer c.Close()
					clients = append(clients, c)
				}
				rules := []string{ep, up}
				for i, c := range clients {
					for j, port := range rules {
						dst, err := net.ResolveUDPAddr("udp4", net.JoinHostPort("127.0.0.1", port))
						if err != nil {
							t.Fatal(err)
						}
						if _, err = c.WriteToUDP([]byte{byte(i), byte(j)}, dst); err != nil {
							t.Fatal(err)
						}
					}
				}
				for i, c := range clients {
					seen := map[byte]bool{}
					for range 2 {
						var b [16]byte
						c.SetReadDeadline(time.Now().Add(3 * time.Second))
						n, addr, err := c.ReadFromUDP(b[:])
						if err != nil || n != 3 || b[1] != byte(i) || b[2] > 1 || seen[b[2]] || b[0] != 'A'+b[2] || fmt.Sprint(addr.Port) != rules[b[2]] {
							t.Fatalf("UDP reply: %v %v %v", b, addr, err)
						}
						seen[b[2]] = true
					}
				}
				eventually(t, func() bool { return srv.stats.associations.Load() == 0 && srv.stats.udpTimeout.Load() >= 12 })
				cancel()
				waitDone(t, func() { <-done })
				eventually(t, func() bool { srv.mu.Lock(); defer srv.mu.Unlock(); return srv.session == nil })
				startClient(t, srv)
				got, _, err = request(ep, []byte("after reconnect"))
				if err != nil || string(got) != "after reconnect" {
					t.Fatalf("reconnect %q: %v", got, err)
				}
			})
		}
	}
}

func request(port string, b []byte) ([]byte, int, error) {
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", port), 5*time.Second)
	if err != nil {
		return nil, 0, err
	}
	defer c.Close()
	tcp := c.(*net.TCPConn)
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if err = writeAll(c, b); err != nil {
		return nil, 0, err
	}
	if err = tcp.CloseWrite(); err != nil {
		return nil, 0, err
	}
	got, err := io.ReadAll(c)
	return got, tcp.LocalAddr().(*net.TCPAddr).Port, err
}

func TestPairing(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv := &server{}
	sess := &serverSession{ctx: ctx, pending: map[string]*pending{
		"expired": {until: time.Now().Add(-time.Second), ready: make(chan struct{})},
		"valid":   {until: time.Now().Add(time.Second), ready: make(chan struct{})},
	}}
	c, other := net.Pipe()
	defer c.Close()
	defer other.Close()
	if srv.attach(sess, "expired", c) || srv.attach(sess, "unknown", c) {
		t.Fatal("accepted expired or unknown ID")
	}
	if !srv.attach(sess, "valid", c) || srv.attach(sess, "valid", c) {
		t.Fatal("pairing not single use")
	}
}

func TestCarrierBindRequiredAndIdentity(t *testing.T) {
	occupied, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	cfg := fixture(t, "tcp", "tls", "tcp://"+freePort(t))
	cfg.Listen = occupied.Addr().String()
	if s, err := bindServer(cfg); err == nil {
		s.closeListeners()
		t.Fatal("bound occupied carrier")
	}
	a, _, err := identity(cfg)
	if err != nil {
		t.Fatal(err)
	}
	b, _, err := identity(cfg)
	if err != nil || a.link() != b.link() {
		t.Fatal("identity not persistent", err)
	}
	if _, err := decodeJoin("tunix://credential-sentinel"); err == nil || strings.Contains(err.Error(), "credential-sentinel") {
		t.Fatalf("link validation: %v", err)
	}
}

func TestPairingExpiryAndSessionBinding(t *testing.T) {
	fwd := freePort(t)
	cfg := fixture(t, "tcp", "tls", "tcp://"+fwd)
	cfg.Keepalive = 2 * time.Second
	cfg.Pair = 150 * time.Millisecond
	srv := startFixture(t, cfg)
	ctx := context.Background()
	ctrl, ack, err := newCarrierDialer(srv.join).connect(ctx, time.Second, Packet{Kind: "control"})
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Close()
	if p, err := receivePacket(ctrl); err != nil || p.Kind != "rules_end" {
		t.Fatalf("rules_end: %v %v", p, err)
	}
	data, _, err := newCarrierDialer(srv.join).connect(ctx, time.Second, Packet{Kind: "data", Session: ack.Session})
	if err != nil {
		t.Fatal(err)
	}
	defer data.Close()
	if err := sendPacket(ctrl, Packet{Kind: "ready"}); err != nil {
		t.Fatal(err)
	}
	if p, err := receivePacket(ctrl); err != nil || p.Kind != "ready" {
		t.Fatalf("ready: %v %v", p, err)
	}
	public, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", fwd))
	if err != nil {
		t.Fatal(err)
	}
	defer public.Close()
	flow, err := receivePacket(ctrl)
	if err != nil || flow.Kind != "flow" {
		t.Fatalf("flow: %v %v", flow, err)
	}
	rejected := func(session string) {
		t.Helper()
		c, _, err := newCarrierDialer(srv.join).connect(ctx, time.Second, Packet{Kind: "data", Session: session, ID: flow.ID})
		if err == nil {
			c.Close()
			t.Fatal("invalid pairing was acknowledged")
		}
	}
	rejected(randomID())
	public.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := public.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("pending flow did not expire: %v", err)
	}
	rejected(ack.Session)
	eventually(t, func() bool { return srv.stats.pairFailures.Load() == 1 })
}

func TestShutdownDuringFlow(t *testing.T) {
	for _, mode := range []string{"tcp", "tcpmux"} {
		t.Run(mode, func(t *testing.T) {
			entered := make(chan struct{})
			left := make(chan struct{})
			backend := tcpBackend(t, func(c *net.TCPConn) {
				close(entered)
				io.Copy(io.Discard, c)
				close(left)
			})
			fwd := freePort(t)
			cfg := fixture(t, mode, "wss", "tcp://"+fwd+"="+backend)
			srv, err := bindServer(cfg)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			srv.start(ctx)
			t.Cleanup(func() { cancel(); waitDone(t, srv.stop) })
			_, clientDone := startClient(t, srv)
			public, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", fwd))
			if err != nil {
				t.Fatal(err)
			}
			defer public.Close()
			select {
			case <-entered:
			case <-time.After(time.Second):
				t.Fatal("backend was not dialed")
			}
			cancel()
			waitDone(t, srv.stop)
			waitDone(t, func() { <-clientDone })
			waitDone(t, func() { <-left })
			public.SetReadDeadline(time.Now().Add(time.Second))
			if _, err := public.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("public socket left open: %v", err)
			}
		})
	}
}

func TestClientAutomaticallyReconnects(t *testing.T) {
	backend := tcpBackend(t, func(c *net.TCPConn) {
		b, err := io.ReadAll(c)
		if err == nil {
			c.Write(b)
		}
	})
	fwd := freePort(t)
	srv := startFixture(t, fixture(t, "tcpmux", "tls", "tcp://"+fwd+"="+backend))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runClient(ctx, srv.join) }()
	t.Cleanup(func() {
		cancel()
		waitDone(t, func() {
			if err := <-done; err != nil {
				t.Error(err)
			}
		})
	})
	var first *serverSession
	eventually(t, func() bool {
		first = srv.active()
		return first != nil
	})
	first.cancel()
	eventually(t, func() bool {
		current := srv.active()
		return current != nil && current.id != first.id
	})
	payload := []byte("after automatic reconnect")
	reply, _, err := request(fwd, payload)
	if err != nil || !bytes.Equal(payload, reply) {
		t.Fatalf("reconnected reply %q: %v", reply, err)
	}
}

// These fixtures exercise UDP socket identity and NAT-T wire payloads with
// clients sharing one IP address. They do not negotiate an IPsec SA.
func TestNATTMultiplePeers(t *testing.T) {
	for _, mode := range []string{"tcp", "tcpmux"} {
		t.Run(mode, func(t *testing.T) {
			const peers = 6
			type datagram struct {
				socket, peer int
				src          netip.AddrPort
			}
			inbound := make(chan datagram, peers*2)
			ports := []string{freePort(t), freePort(t)}
			var mappings []string
			for index, port := range ports {
				backend, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					t.Fatal(err)
				}
				mappings = append(mappings, "udp://"+port+"="+backend.LocalAddr().String())
				done := make(chan struct{})
				t.Cleanup(func() { backend.Close(); <-done })
				go func() {
					defer close(done)
					var buf [1500]byte
					for {
						n, src, err := backend.ReadFromUDPAddrPort(buf[:])
						if err != nil {
							return
						}
						inbound <- datagram{index, int(buf[n-1]), src}
						backend.WriteToUDPAddrPort(buf[:n], src)
					}
				}()
			}
			srv := startFixture(t, fixture(t, mode, "tls", mappings...))
			startClient(t, srv)
			var group sync.WaitGroup
			for id := range peers {
				group.Go(func() {
					c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
					if err != nil {
						t.Error(err)
						return
					}
					defer c.Close()
					c.SetDeadline(time.Now().Add(2 * time.Second))
					payloads := [][]byte{{0x11, 0x22, 0x33, byte(id)}, {0, 0, 0, 0, 0xab, 0xcd, byte(id)}}
					for idx, payload := range payloads {
						dst, err := netip.ParseAddrPort("127.0.0.1:" + ports[idx])
						if err != nil {
							t.Error(err)
							return
						}
						if _, err = c.WriteToUDPAddrPort(payload, dst); err != nil {
							t.Error(err)
							return
						}
						var reply [32]byte
						n, src, err := c.ReadFromUDPAddrPort(reply[:])
						if err != nil || src != dst || !bytes.Equal(payload, reply[:n]) {
							t.Errorf("peer %d, rule %d: reply %x from %s (%v)", id, idx, reply[:n], src, err)
							return
						}
					}
				})
			}
			group.Wait()
			seen := [2]map[netip.AddrPort]int{make(map[netip.AddrPort]int), make(map[netip.AddrPort]int)}
			for len(inbound) > 0 {
				p := <-inbound
				if previous, ok := seen[p.socket][p.src]; ok {
					t.Errorf("peers %d and %d share backend tuple %s on rule %d", previous, p.peer, p.src, p.socket)
				}
				seen[p.socket][p.src] = p.peer
			}
			if len(seen[0]) != peers || len(seen[1]) != peers {
				t.Fatalf("backend association counts: %d, %d", len(seen[0]), len(seen[1]))
			}
		})
	}
}

func TestPerAddressUDPBindings(t *testing.T) {
	for _, mode := range []string{"tcp", "tcpmux"} {
		t.Run(mode, func(t *testing.T) {
			b1, b2 := udpBackend(t, 'A'), udpBackend(t, 'B')
			p := freePort(t)
			cfg := fixture(t, mode, "tls", "udp://127.0.0.1:"+p+"="+b1, "udp://127.0.0.2:"+p+"="+b2)
			srv := startFixture(t, cfg)
			startClient(t, srv)
			for idx, host := range []string{"127.0.0.1", "127.0.0.2"} {
				c, err := net.Dial("udp4", net.JoinHostPort(host, p))
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				c.SetDeadline(time.Now().Add(2 * time.Second))
				if _, err := c.Write([]byte("probe")); err != nil {
					t.Fatal(err)
				}
				var buf [32]byte
				n, err := c.Read(buf[:])
				if err != nil || string(buf[:n]) != string(rune('A'+idx))+"probe" {
					t.Fatalf("%s: response %q: %v", host, buf[:n], err)
				}
			}
		})
	}
}

func TestAdvertiseOptionalAndIndependentBinds(t *testing.T) {
	raw := `listen: 127.0.0.1:4443
transport: tcp
carrier: {type: tls}
forwarders: ['127.0.0.2:4443=3']
`
	c, err := parseConfig(strings.NewReader(raw))
	if err != nil || c.Advertise != "127.0.0.1:4443" {
		t.Fatalf("config: %v, advertise %q", err, c.Advertise)
	}
	if _, err := parseConfig(strings.NewReader(strings.Replace(raw, "127.0.0.2:4443", "0.0.0.0:4443", 1))); err == nil {
		t.Fatal("accepted IPv4 wildcard conflict")
	}
}

func TestDefaultMappingAddresses(t *testing.T) {
	tcp := tcpBackend(t, func(c *net.TCPConn) {
		b, err := io.ReadAll(c)
		if err == nil {
			c.Write(b)
		}
	})
	udp := udpBackend(t, 'U')
	fwd := freePort(t)
	_, tcpPort, _ := net.SplitHostPort(tcp)
	_, udpPort, _ := net.SplitHostPort(udp)
	srv := startFixture(t, fixture(t, "tcp", "tls", fwd+"="+tcpPort, "udp://"+fwd+"="+udpPort))
	startClient(t, srv)
	if reply, _, err := request(fwd, []byte("tcp")); err != nil || string(reply) != "tcp" {
		t.Fatalf("TCP: %q %v", reply, err)
	}
	conn, err := net.Dial("udp4", net.JoinHostPort("127.0.0.1", fwd))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte("udp")); err != nil {
		t.Fatal(err)
	}
	var buf [20]byte
	n, err := conn.Read(buf[:])
	if err != nil || string(buf[:n]) != "Uudp" {
		t.Fatalf("UDP: %q %v", buf[:n], err)
	}
}

func TestBusyForwardersRecoverWithoutRestart(t *testing.T) {
	tcpBusy, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpBusy.Close()
	udpBusy, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udpBusy.Close()
	tcpPort := portOf(tcpBusy.Addr().String())
	udpPort := portOf(udpBusy.LocalAddr().String())
	tcpTarget := tcpBackend(t, func(c *net.TCPConn) {
		b, e := io.ReadAll(c)
		if e == nil {
			c.Write(b)
		}
	})
	udpTarget := udpBackend(t, 'U')
	healthy := freePort(t)
	cfg := fixture(t, "tcp", "tls", "tcp://"+healthy+"="+tcpTarget, "tcp://"+tcpPort+"="+tcpTarget, "udp://"+udpPort+"="+udpTarget)
	srv := startFixture(t, cfg)
	startClient(t, srv)
	original := srv.active()
	if reply, _, err := request(healthy, []byte("ok")); err != nil || string(reply) != "ok" {
		t.Fatalf("healthy forwarder: %q %v", reply, err)
	}
	tcpBusy.Close()
	udpBusy.Close()
	eventually(t, func() bool {
		reply, _, err := request(tcpPort, []byte("recovered"))
		return err == nil && string(reply) == "recovered"
	})
	conn, err := net.Dial("udp4", net.JoinHostPort("127.0.0.1", udpPort))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	eventually(t, func() bool {
		conn.SetDeadline(time.Now().Add(100 * time.Millisecond))
		if _, err := conn.Write([]byte("udp")); err != nil {
			return false
		}
		var reply [16]byte
		n, err := conn.Read(reply[:])
		return err == nil && string(reply[:n]) == "Uudp"
	})
	if srv.active() != original {
		t.Fatal("forwarders did not recover on the original session")
	}
}

// A wildcard listener must reply from the address originally contacted by each peer.
func TestWildcardUDPReplySource(t *testing.T) {
	target := udpBackend(t, 'U')
	public := freePort(t)
	srv := startFixture(t, fixture(t, "tcpmux", "tls", "udp://"+public+"="+target))
	startClient(t, srv)
	for _, host := range []string{"127.0.0.1", "127.0.0.2"} {
		conn, err := net.Dial("udp4", net.JoinHostPort(host, public))
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := conn.Write([]byte("NAT-T")); err != nil {
			conn.Close()
			t.Fatal(err)
		}
		var reply [16]byte
		n, err := conn.Read(reply[:])
		conn.Close()
		if err != nil || string(reply[:n]) != "UNAT-T" {
			t.Fatalf("destination %s: reply %q, %v", host, reply[:n], err)
		}
	}
}

func TestProxyForwarderReportsBackendFailureAndRecovers(t *testing.T) {
	for _, mode := range []string{"tcp", "tcpmux"} {
		t.Run(mode, func(t *testing.T) {
			dest := freePort(t)
			public := freePort(t)
			target := net.JoinHostPort("127.0.0.1", dest)
			var output bytes.Buffer
			// Buffer access is serialized by slog's handler. Inspect it after stopping both sides.
			previous := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&output, nil)))
			t.Cleanup(func() { slog.SetDefault(previous) })
			cfg := fixture(t, mode, "wss", "tcp://"+public+"="+target+"?pp=1")
			srv := startFixture(t, cfg)
			cancel, done := startClient(t, srv)
			if reply, _, _ := request(public, []byte("before")); len(reply) != 0 {
				t.Fatalf("unexpected backend response: %q", reply)
			}
			eventually(t, func() bool { return srv.stats.pairFailures.Load() != 0 })
			backend, err := net.Listen("tcp4", target)
			if err != nil {
				t.Fatal(err)
			}
			defer backend.Close()
			go func() {
				c, err := backend.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				c.SetDeadline(time.Now().Add(3 * time.Second))
				b, err := io.ReadAll(c)
				if err == nil && len(b) >= 28 && bytes.Equal(b[:12], []byte{13, 10, 13, 10, 0, 13, 10, 'Q', 'U', 'I', 'T', 10}) {
					c.Write(b[28:])
				}
			}()
			if reply, _, err := request(public, []byte("after")); err != nil || string(reply) != "after" {
				t.Fatalf("backend recovery: %q %v", reply, err)
			}
			cancel()
			waitDone(t, func() { <-done })
			waitDone(t, srv.stop)
			for _, label := range []string{"stage=backend_dial", "stage=backend_rejected", "target=" + target, "proxy_v2=true"} {
				if !strings.Contains(output.String(), label) {
					t.Errorf("missing diagnostic %s", label)
				}
			}
		})
	}
}

func TestLegacyConfigDataCarrierStaysConnectedWhileIdle(t *testing.T) {
	for _, mode := range []string{"tcp", "tcpmux"} {
		t.Run(mode, func(t *testing.T) {
			port := freePort(t)
			cfg := fixture(t, mode, "wss", "tcp://"+port)
			srv := startFixture(t, cfg)
			_, done := startClient(t, srv)
			session := srv.active()
			select {
			case <-done:
				t.Fatal("idle session disconnected")
			case <-time.After(2200 * time.Millisecond):
			}
			if srv.active() != session {
				t.Fatal("idle data carrier replaced the session")
			}
		})
	}
}

func TestHalfClosedFlowReleasesCapacity(t *testing.T) {
	for _, mode := range []string{"tcp", "tcpmux"} {
		t.Run(mode, func(t *testing.T) {
			release := make(chan struct{})
			backend := tcpBackend(t, func(c *net.TCPConn) { io.Copy(c, c); <-release })
			port := freePort(t)
			cfg := fixture(t, mode, "tls", "tcp://"+port+"="+backend)
			cfg.MaxFlows = 1
			cfg.HalfCloseIdle = 100 * time.Millisecond
			srv := startFixture(t, cfg)
			startClient(t, srv)
			defer close(release)
			addr := "127.0.0.1:" + port
			for i := 0; i < 2; i++ {
				c, err := net.DialTimeout("tcp", addr, time.Second)
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				c.SetDeadline(time.Now().Add(2 * time.Second))
				if _, err = c.Write([]byte("x")); err != nil {
					t.Fatal(err)
				}
				var b [1]byte
				if _, err = io.ReadFull(c, b[:]); err != nil || b[0] != 'x' {
					t.Fatalf("flow %d: %q %v", i, b, err)
				}
				if err = c.(*net.TCPConn).CloseWrite(); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestTCPFlowWaitsForControlQueue(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	session := &serverSession{ctx: ctx, control: make(chan Packet, 1), pending: make(map[string]*pending)}
	session.control <- Packet{Kind: "occupied"}
	srv := server{cfg: Settings{Transport: "tcp", Pair: 2 * time.Second}}
	local, peer := net.Pipe()
	defer peer.Close()
	finished := make(chan struct{})
	go func() { defer close(finished); srv.forwardTCP(session, Rule{}, local) }()
	eventually(t, func() bool { session.mu.Lock(); defer session.mu.Unlock(); return len(session.pending) == 1 })
	<-session.control
	select {
	case flow := <-session.control:
		srv.rejectPair(session, flow.ID, "backend_rejected")
	case <-time.After(time.Second):
		t.Fatal("queued flow did not resume")
	}
	<-finished
	if srv.stats.droppedTCP.Load() != 0 {
		t.Fatal("flow dropped during brief saturation")
	}
}
