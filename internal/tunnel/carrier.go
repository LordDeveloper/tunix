package tunnel

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/coder/websocket"
)

func dialTLS(ctx context.Context, addr string, config *tls.Config) (net.Conn, error) {
	d := tls.Dialer{Config: config}
	return d.DialContext(ctx, "tcp", addr)
}

// traceTCP captures cumulative counter deltas on the physical carrier.
func traceTCP(c net.Conn, transport, carrier, direction string) func() {
	if !slog.Default().Enabled(context.Background(), slog.LevelDebug) {
		return func() {}
	}
	if tc, ok := c.(*tls.Conn); ok {
		c = tc.NetConn()
	}
	tcp, ok := c.(*net.TCPConn)
	if !ok {
		return func() {}
	}
	return tcpStats(tcp, transport, carrier, direction)
}

type closingConn struct {
	net.Conn
	beforeClose func()
	ping        func(context.Context) error
	once        sync.Once
}

func (c *closingConn) Close() error {
	var err error
	c.once.Do(func() {
		c.beforeClose()
		err = c.Conn.Close()
	})
	return err
}

func websocketConn(ws *websocket.Conn, trace func()) net.Conn {
	wire := websocket.NetConn(context.Background(), ws, websocket.MessageBinary)
	ws.SetReadLimit(maxDatagram + udpHeader)
	return &closingConn{Conn: wire, ping: ws.Ping, beforeClose: func() {
		if trace != nil {
			trace()
		}
		ws.CloseNow()
	}}
}

// Keep the shared WSS data carrier active even when there are no forwarded packets.
func (c *closingConn) keepalive(ctx context.Context, interval time.Duration, name string) {
	tick := time.NewTicker(max(time.Second, interval))
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			probe, cancel := context.WithTimeout(ctx, max(time.Second, interval))
			err := c.ping(probe)
			cancel()
			if err != nil {
				if ctx.Err() == nil {
					slog.Warn("WSS data carrier keepalive failed", "role", "server", "name", name, "error", err)
					c.Close()
				}
				return
			}
		}
	}
}

type carrierListener struct {
	net.Listener
	slots              chan struct{}
	transport, carrier string
}

func (l *carrierListener) Accept() (net.Conn, error) {
	for {
		raw, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.slots <- struct{}{}:
			stats := traceTCP(raw, l.transport, l.carrier, "server")
			return &closingConn{Conn: raw, beforeClose: func() { stats(); <-l.slots }}, nil
		default:
			raw.Close()
		}
	}
}
