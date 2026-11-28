package manager

import (
	"context"
	"fmt"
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
	verb, output, timeout := "client-run", "journal", "infinity"
	if role == "server" {
		verb, output, timeout = "run", "null", "30s"
	}
	data := fmt.Sprintf(`[Unit]
Description=Tunix %s %s
After=network.target
StartLimitIntervalSec=0

[Service]
Type=notify
UMask=0077
ExecStart=:%s %s %s
StandardOutput=%s
StandardError=journal
TimeoutStartSec=%s
Restart=on-failure
RestartSec=1s
RestartPreventExitStatus=1 42
RestartForceExitStatus=43

[Install]
WantedBy=multi-user.target
`, role, t.Name, quote(executable), verb, t.Name, output, timeout)
	path := filepath.Join(t.Directory, unit)
	if previous, err := os.ReadFile(path); err != nil || string(previous) != data {
		if err := atomicFile(path, []byte(data)); err != nil {
			return err
		}
	}
	args := []string{"link", path}
	if target, err := os.Readlink(filepath.Join("/etc/systemd/system", unit)); err == nil && target == filepath.Join(t.Directory, "runtime", unit) {
		args = append([]string{"--force"}, args...)
	}
	if err := command(ctx, io.Discard, stderr, "systemctl", args...); err != nil {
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
	if action == "restart" {
		if err := t.Register(ctx, role, stderr); err != nil {
			return err
		}
		if t.Active(ctx, role) {
			if err := command(ctx, stdout, stderr, "systemctl", "kill", "--kill-who=main", "--signal=USR1", unit); err != nil {
				return fmt.Errorf("request restart for %s: %w", unit, err)
			}
			return nil
		}
		return command(ctx, stdout, stderr, "systemctl", "--no-block", "restart", unit)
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

	}
	if err := command(ctx, stdout, stderr, "systemctl", "--no-pager", action, unit); err != nil {
		if role == "client" && action == "start" {
			var status strings.Builder
			if e := command(ctx, &status, io.Discard, "systemctl", "show", "--property=ExecMainStatus", "--value", unit); e == nil && strings.TrimSpace(status.String()) == strconv.Itoa(ClientRejectedStatus) {
				return io.EOF
			}
		}
		return fmt.Errorf("%s %s using systemd: %w", action, unit, err)
	}
	return nil
}

const ClientRejectedStatus = 42
const RestartStatus = 43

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
