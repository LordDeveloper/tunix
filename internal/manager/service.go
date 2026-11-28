package manager

import (
	"context"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

func (t Tunnel) Unit(role string) string {
	if role == "client" {
		return "tunix-client." + t.Name + ".service"
	}
	return "tunix-" + t.Name + ".service"
}

func command(ctx context.Context, stdout, stderr io.Writer, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout, cmd.Stderr = stdout, stderr
	return cmd.Run()
}

func (t Tunnel) Register(ctx context.Context, role string, stderr io.Writer) error {
	if !t.Has(role) {
		return fmt.Errorf("missing or insecure %s configuration for %s", role, t.Name)
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	executable, err = filepath.EvalSymlinks(executable)
	if err != nil {
		return err
	}
	unit := t.Unit(role)
	quote := func(s string) string { return strconv.Quote(strings.ReplaceAll(s, "%", "%%")) }
	output := "StandardOutput=journal"
	kind, verb := "notify", "client-run"
	if role == "server" {
		if err := t.prepareLinkFile(); err != nil {
			return err
		}
		kind, verb = "exec", "run"
		output = "StandardOutput=truncate:" + strings.ReplaceAll(t.LinkFile, "%", "%%")
	}
	data := fmt.Sprintf(`[Unit]
Description=Tunix %s %s
After=network.target

[Service]
Type=%s
UMask=0077
ExecStart=:%s %s %s
%s
StandardError=journal
TimeoutStartSec=30s

[Install]
WantedBy=multi-user.target
`, role, t.Name, kind, quote(executable), verb, t.Name, output)
	path := filepath.Join(t.Runtime, unit)
	if previous, err := os.ReadFile(path); err != nil || string(previous) != data {
		if err := atomicFile(path, []byte(data)); err != nil {
			return err
		}
	}
	if err := command(ctx, io.Discard, stderr, "systemctl", "link", path); err != nil {
		return fmt.Errorf("register %s: %w", unit, err)
	}
	return command(ctx, io.Discard, stderr, "systemctl", "daemon-reload")
}

func (t Tunnel) Active(ctx context.Context, role string) bool {
	return command(ctx, io.Discard, io.Discard, "systemctl", "is-active", "--quiet", t.Unit(role)) == nil
}

func (t Tunnel) Service(ctx context.Context, role, action string, stdout, stderr io.Writer) error {
	unit := t.Unit(role)
	if !t.Has(role) {
		return fmt.Errorf("missing or insecure %s configuration for %s", role, t.Name)
	}
	if action == "logs" {
		return command(ctx, stdout, stderr, "journalctl", "--no-pager", "-n", "100", "-u", unit)
	}
	switch action {
	case "start", "stop", "status":
	default:
		return fmt.Errorf("unknown service action %q", action)
	}
	if action == "start" {
		if err := t.Register(ctx, role, stderr); err != nil {
			return err
		}
		if role == "client" {
			if err := os.Remove(t.clientError()); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
	}
	if err := command(ctx, stdout, stderr, "systemctl", "--no-pager", action, unit); err != nil {
		if role == "client" && action == "start" {
			if info, e := os.ReadFile(t.clientError()); e == nil && string(info) == "EOF\n" {
				return io.EOF
			}
		}
		return fmt.Errorf("%s %s using systemd: %w", action, unit, err)
	}
	return nil
}

func (t Tunnel) clientError() string { return filepath.Join(t.Runtime, "client.error") }

func (t Tunnel) ClientFailed(err error) {
	if errors.Is(err, io.EOF) {
		_ = atomicFile(t.clientError(), []byte("EOF\n"))
	}
}

func NotifyReady() error {
	address := os.Getenv("NOTIFY_SOCKET")
	if address == "" {
		return nil
	}
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: address, Net: "unixgram"})
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = io.WriteString(conn, "READY=1")
	return err
}

func (t Tunnel) prepareLinkFile() error {
	fd, err := unix.Open(t.LinkFile, unix.O_WRONLY|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), t.LinkFile)
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("join link path must be a regular file")
	}
	return f.Chmod(0600)
}
