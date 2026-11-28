package tunnel

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net"
	"sync"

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
	return &closingConn{Conn: wire, beforeClose: func() {
		if trace != nil {
			trace()
		}
		ws.CloseNow()
	}}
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
