package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

func commands(t *testing.T, tools map[string]string) {
	t.Helper()
	bin := t.TempDir()
	for name, body := range tools {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
}
func TestMenuAndTLS(t *testing.T) {
	commands(t, map[string]string{
		"systemctl":  `if [ "$1" = show ]; then printf 'MainPID=1000\nInvocationID=0123456789abcdef\n'; fi`,
		"nano":       `printf 'nano opened %s\n' "$2"`,
		"journalctl": `printf 'journal for %s\n' "$*"`,
	})
	var stdout, stderr bytes.Buffer
	app := New("test-build", strings.NewReader("2\neast\n2\n9443\ntunnel.example.com\n\n1\n1\n1\n2\n5\n6\n1\n3\n9\n2\n6\n"), &stdout, &stderr)
	app.store.Root = t.TempDir()
	app.store.UnitDir = t.TempDir()
	if err := app.Run(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"TUNIX test-build", "Manage Tunnels", "Create Tunnel", "Join tunnel", "Update", "Tunnel east created.", "Join link: tunix://", "Get join link", "TLS Certificates", "SHA-256:", "nano opened", "Tunnel east (server)\nPrivate IPv4: disabled\nTunnel listener: 0.0.0.0:9443 (tcpmux)\nConfigured forwarders:", "journal for", "--lines=25", "--follow", "_PID=1000", "tunnels/east/server.yaml"} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("missing %q in %s", want, stdout.String())
		}
	}
	if stderr.Len() != 0 {
		t.Fatal(stderr.String())
	}
	cfg, err := os.ReadFile(filepath.Join(app.store.Root, "tunnels", "east", "server.yaml"))
	if err != nil || !bytes.Contains(cfg, []byte("transport: tcpmux")) || !bytes.Contains(cfg, []byte("tunnel.example.com:9443")) {
		t.Fatalf("wrong template %s: %v", cfg, err)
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
	commands(t, map[string]string{"systemctl": `[ "$1" != is-active ]`})
	root := t.TempDir()
	mk := New("dev", strings.NewReader(""), io.Discard, io.Discard)
	mk.store.Root = root
	mk.store.UnitDir = t.TempDir()
	var wg sync.WaitGroup
	ctx, cancel := context.WithCancel(t.Context())
	defer func() { cancel(); wg.Wait() }()
	type route struct {
		port, address string
		payload       []byte
	}
	running := make([]route, 0, 2)
	for _, name := range []string{"east", "west"} {
		if _, err := mk.store.Create(name, "tcpmux"); err != nil {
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
		app.store.UnitDir = t.TempDir()
		wg.Go(func() {
			if err := app.Run(ctx, []string{"run", name}); err != nil {
				t.Errorf("run %s: %v", name, err)
			}
		})
		select {
		case link := <-links:
			var stdout bytes.Buffer
			join := New("dev", strings.NewReader(""), &stdout, io.Discard)
			join.store.Root = root
			join.store.UnitDir = t.TempDir()
			if err := join.Run(ctx, []string{"join", link}); err != nil || stdout.String() != "Client joined to "+name+" tunnel\n" {
				t.Fatalf("join: %v %q", err, stdout.String())
			}
			wg.Go(func() {
				if err := mk.Run(ctx, []string{"client-run", name}); err != nil {
					t.Errorf("client-run %s: %v", name, err)
				}
			})

		case <-time.After(3 * time.Second):
			t.Fatalf("timeout starting %s", name)
		}
		for _, name := range []string{"state", "runtime"} {
			if _, err := os.Stat(filepath.Join(managed.Directory, name)); !os.IsNotExist(err) {
				t.Fatalf("unexpected %s directory: %v", name, err)
			}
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
					if err := mk.Run(ctx, []string{"client-run", r.port}); !errors.Is(err, io.EOF) {
						t.Fatalf("second client error: %v", err)
					}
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

func TestMenuRandomNameAndJoin(t *testing.T) {
	commands(t, map[string]string{"systemctl": `
    case "$*" in
     *"--no-pager start tunix-client."*) exit 1 ;;
     *) exit 0 ;;
    esac`})
	host := defaultServerIP()
	if host == "" {
		t.Skip("no usable network address")
	}
	var stdout, stderr bytes.Buffer
	create := New("test-build", strings.NewReader("2\n\n1\n\n\n\n6\n"), &stdout, &stderr)
	create.store.Root = t.TempDir()
	create.store.UnitDir = t.TempDir()
	if err := create.Run(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	names, err := create.store.List()
	if err != nil || len(names) != 1 || !regexp.MustCompile(`^tunnel-[a-z2-7]{10}$`).MatchString(names[0]) {
		t.Fatalf("generated name: %v %v", names, err)
	}
	if !strings.Contains(stdout.String(), "Tunnel name ["+names[0]+"]") {
		t.Fatal("default name was not shown")
	}
	server, err := create.store.Open(names[0])
	if err != nil {
		t.Fatal(err)
	}
	config, err := os.ReadFile(server.Config)
	if err != nil || !strings.Contains(string(config), fmt.Sprintf("advertise: %q", net.JoinHostPort(host, "8443"))) {
		t.Fatalf("generated config is missing the suggested endpoint: %s (%v)", config, err)
	}
	link, err := server.JoinLink("")
	if err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	client := New("test-build", strings.NewReader("3\n"+link+"\n6\n"), &stdout, &stderr)
	client.store.Root = t.TempDir()
	client.store.UnitDir = t.TempDir()
	if err := client.Run(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	if stderr.Len() != 0 || !strings.Contains(stdout.String(), "Client joined to "+names[0]+" tunnel") || strings.Contains(stdout.String(), link) {
		t.Fatalf("join output: %s %s", stdout.String(), stderr.String())
	}
	managed, err := client.store.Open(names[0])
	if err != nil || !managed.Has("client") {
		t.Fatalf("client was not saved: %v", err)
	}
}

func TestMenuToggleAndDeleteConfirmation(t *testing.T) {
	commands(t, map[string]string{"systemctl": `if [ "$1" = show ]; then printf '%s\n' active; fi; printf '%s\n' "$*" >&2`})
	var out, stderr bytes.Buffer
	input := strings.NewReader("1\n1\n3\n8\n\n8\ny\n6\n")
	app := New("dev", input, &out, &stderr)
	app.store.Root = t.TempDir()
	app.store.UnitDir = t.TempDir()
	if err := app.Run(t.Context(), []string{"create", "east"}); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(app.store.Root, "tunnels", "east")
	if err := app.Run(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	if strings.Count(out.String(), "[y/N]") != 2 || !strings.Contains(out.String(), "Tunnel east (server) deleted.") {
		t.Fatal("delete confirmation flow failed")
	}
	if !strings.Contains(stderr.String(), "--no-pager stop tunix-east.service") || !strings.Contains(stderr.String(), "disable --now tunix-east.service") {
		t.Fatal(stderr.String())
	}
	for _, p := range []string{dir, filepath.Join(app.store.UnitDir, "tunix-east.service")} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("%s should have been removed: %v", p, err)
		}
	}
}

func TestEditRestartsOnlyAfterValidChange(t *testing.T) {
	for _, scenario := range []string{"unchanged", "valid", "invalid"} {
		t.Run(scenario, func(t *testing.T) {
			edit := "exit 0"
			if scenario == "valid" {
				edit = `printf '\n# edited\n' >> "$2"`
			}
			if scenario == "invalid" {
				edit = `printf '\ninvalid_config_field: true\n' >> "$2"`
			}
			commands(t, map[string]string{
				"nano":      edit,
				"systemctl": `printf '%s\n' "$*" >&2`,
			})
			var output, logs bytes.Buffer
			app := New("test", strings.NewReader(""), &output, &logs)
			app.store.Root = t.TempDir()
			app.store.UnitDir = t.TempDir()
			tunnel, err := app.store.Create("east", "tcp")
			if err != nil {
				t.Fatal(err)
			}
			config, err := os.ReadFile(tunnel.Config)
			if err != nil || !bytes.Contains(config, []byte("forwarders: []")) {
				t.Fatalf("initial config %s: %v", config, err)
			}
			err = (screen{app: app}).editTunnel(t.Context(), tunnel, "server", tunnel.Config)
			if (err != nil) != (scenario == "invalid") {
				t.Fatalf("edit error: %v", err)
			}
			restarted := strings.Contains(logs.String(), "--signal=USR1")
			if restarted != (scenario == "valid") {
				t.Fatalf("unexpected restart state: %s", logs.String())
			}
		})
	}
}

func TestServiceMenuActsOnBothRolesAndAllTunnels(t *testing.T) {
	commands(t, map[string]string{"systemctl": `printf '%s\n' "$*" >&2`})
	var output, stderr bytes.Buffer
	app := New("test", strings.NewReader("4\n3\n2\n1\n4\n6\n"), &output, &stderr)
	app.store.Root = t.TempDir()
	app.store.UnitDir = t.TempDir()
	t1, err := app.store.Create("east", "tcp")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := app.store.Create("west", "tcpmux"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(t1.ClientConfig, []byte("fixture: true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := app.Run(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	for _, unit := range []string{"tunix-east.service", "tunix-client.east.service", "tunix-west.service"} {
		for _, verb := range []string{"--no-pager stop ", "--no-block start ", "kill --kill-who=main --signal=USR1 "} {
			if !strings.Contains(stderr.String(), verb+unit) {
				t.Errorf("missing %s%s", verb, unit)
			}
		}
	}
	for _, verb := range []string{"start", "stop", "restart"} {
		if !strings.Contains(output.String(), verb+" accepted for 3 of 3 tunnel services.") {
			t.Errorf("missing %s result", verb)
		}
	}
}

func TestTerminalMenuUsesColorsAndSelectionBackground(t *testing.T) {
	var out bytes.Buffer
	app := New("v-test", strings.NewReader(""), &out, io.Discard)
	s := screen{app: app}
	s.drawMenu("Main menu", []string{"Manage Tunnels", "Service"}, 1)
	for _, want := range []string{"██████", "v-test", "\x1b[96m1) Manage Tunnels", "\x1b[1;30;106m › 2) Service"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing rendered element %q", want)
		}
	}
}
