package cli

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestMenuAndTLS(t *testing.T) {
	var stdout, stderr bytes.Buffer
	app := New("test-build", strings.NewReader("2\neast\n1\n1\n6\n7\n2\n4\n"), &stdout, &stderr)
	app.store.Root = t.TempDir()
	if err := app.Run(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"TUNIX test-build", "Manage Tunnels", "Create Tunnel", "Update", "Created east", "tunnels/east/server.yaml"} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("missing %q in %s", want, stdout.String())
		}
	}
	if stderr.Len() != 0 {
		t.Fatal(stderr.String())
	}
	cert := filepath.Join(app.store.Root, "tunnels", "east", "certificates", "identity.pem")
	old, err := os.ReadFile(cert)
	if err != nil {
		t.Fatal(err)
	}
	for _, rotate := range []bool{false, true} {
		args := []string{"tls", "generate", "east"}
		if rotate {
			args = append(args, "--rotate")
		}
		if err := app.Run(t.Context(), args); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(cert)
		if err != nil || bytes.Equal(old, data) == rotate {
			t.Fatalf("identity rotation %t: %v", rotate, err)
		}
	}
}

type linkWriter chan string

func (w linkWriter) Write(b []byte) (int, error) {
	w <- strings.TrimSpace(string(b))
	return len(b), nil
}

func TestTwoNamedTunnels(t *testing.T) {
	root := t.TempDir()
	mk := New("dev", strings.NewReader(""), io.Discard, io.Discard)
	mk.store.Root = root
	var wg sync.WaitGroup
	ctx, cancel := context.WithCancel(t.Context())
	defer func() { cancel(); wg.Wait() }()
	type route struct {
		port, address string
		payload       []byte
	}
	running := make([]route, 0, 2)
	for _, name := range []string{"east", "west"} {
		if err := mk.Run(ctx, []string{"create", name}); err != nil {
			t.Fatal(err)
		}
		managed, err := mk.store.Open(name)
		if err != nil {
			t.Fatal(err)
		}
		backend := listen(t)
		t.Cleanup(func() { backend.Close() })
		go func() {
			conn, err := backend.Accept()
			if err == nil {
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(5 * time.Second))
				payload, _ := io.ReadAll(conn)
				conn.Write(append([]byte(name+":"), payload...))
			}
		}()
		carrier, fwd := listen(t), listen(t)
		adv, dst := carrier.Addr().String(), fwd.Addr().String()
		_, forwardPort, _ := net.SplitHostPort(dst)
		carrier.Close()
		fwd.Close()
		cfg := fmt.Sprintf("listen: %q\nadvertise: %q\ntransport: tcpmux\ncarrier:\n  type: tls\nforwarders:\n  - %q\n", adv, adv, "tcp://"+forwardPort+"="+backend.Addr().String())
		if err := os.WriteFile(managed.Config, []byte(cfg), 0600); err != nil {
			t.Fatal(err)
		}
		links := make(linkWriter, 1)
		app := New("dev", strings.NewReader(""), links, io.Discard)
		app.store.Root = root
		wg.Go(func() {
			if err := app.Run(ctx, []string{"run", name}); err != nil {
				t.Errorf("run %s: %v", name, err)
			}
		})
		select {
		case link := <-links:
			wg.Go(func() {
				if err := mk.Run(ctx, []string{"join", link}); err != nil {
					t.Errorf("join %s: %v", name, err)
				}
			})
		case <-time.After(3 * time.Second):
			t.Fatalf("timeout starting %s", name)
		}
		if _, err := os.Stat(filepath.Join(managed.State, "join.key")); err != nil {
			t.Fatal(err)
		}
		running = append(running, route{name, dst, []byte(name + ":hello")})
	}
	for _, r := range running {
		until := time.Now().Add(3 * time.Second)
		for {
			conn, err := net.DialTimeout("tcp", r.address, 100*time.Millisecond)
			if err == nil {
				conn.SetDeadline(time.Now().Add(300 * time.Millisecond))
				conn.Write([]byte("hello"))
				conn.(*net.TCPConn).CloseWrite()
				reply, _ := io.ReadAll(conn)
				conn.Close()
				if bytes.Equal(reply, r.payload) {
					break
				}
			}
			if time.Now().After(until) {
				t.Fatalf("no reply through %s", r.port)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
}

func listen(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return l
}
