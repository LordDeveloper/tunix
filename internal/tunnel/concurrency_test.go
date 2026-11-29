package tunnel

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"
)

func TestConcurrentOpenFlows(t *testing.T) {
	if os.Getenv("TUNIX_LOAD") == "" {
		t.Skip("set TUNIX_LOAD to run the concurrency test")
	}
	for _, mode := range []string{"tcp", "tcpmux"} {
		t.Run(mode, func(t *testing.T) {
			target := tcpBackend(t, func(c *net.TCPConn) { c.SetDeadline(time.Time{}); io.Copy(c, c) })
			port := freePort(t)
			srv := startFixture(t, fixture(t, mode, "tls", "tcp://"+port+"="+target))
			startClient(t, srv)
			conns := make([]net.Conn, 1536)
			defer func() {
				for _, conn := range conns {
					if conn != nil {
						conn.Close()
					}
				}
			}()
			parallel := make(chan struct{}, 48)
			var wg sync.WaitGroup
			for pass := 0; pass < 2; pass++ {
				for i := range conns {
					parallel <- struct{}{}
					wg.Go(func() {
						defer func() { <-parallel }()
						if pass == 0 {
							conn, err := net.DialTimeout("tcp", "127.0.0.1:"+port, 10*time.Second)
							if err != nil {
								t.Error(err)
								return
							}
							conns[i] = conn
						}
						conn := conns[i]
						if conn == nil {
							return
						}
						conn.SetDeadline(time.Now().Add(15 * time.Second))
						data := []byte(fmt.Sprintf("%04d/%d", i, pass))
						if _, err := conn.Write(data); err != nil {
							t.Error(err)
							return
						}
						reply := make([]byte, len(data))
						if _, err := io.ReadFull(conn, reply); err != nil || !bytes.Equal(reply, data) {
							t.Errorf("flow %d echo: %q, %v", i, reply, err)
						}
					})
				}
				wg.Wait()
				if t.Failed() {
					return
				}
			}
		})
	}
}
