package manager

import (
	"context"
	"errors"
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
	data := fmt.Sprintf(`# Managed by tunix
[Unit]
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
	path := filepath.Join(t.UnitDir, unit)
	legacy, _ := os.Readlink(path)
	previous, exists, err := t.ownedUnit(role)
	if err != nil {
		return err
	}
	migrates := legacy == filepath.Join(t.Directory, unit) || legacy == filepath.Join(t.Directory, "runtime", unit)
	var enabled strings.Builder
	if migrates {
		_ = command(ctx, &enabled, io.Discard, "systemctl", "is-enabled", unit)
	}
	if !exists || string(previous) != data {
		if err := atomicFileMode(path, []byte(data), 0644); err != nil {
			return err
		}
	}

	if err := command(ctx, io.Discard, stderr, "systemctl", "daemon-reload"); err != nil {
		return err
	}
	if migrates {
		switch strings.TrimSpace(enabled.String()) {
		case "enabled":
			if err := command(ctx, io.Discard, stderr, "systemctl", "reenable", unit); err != nil {
				return err
			}
		case "enabled-runtime":
			if err := command(ctx, io.Discard, stderr, "systemctl", "--runtime", "reenable", unit); err != nil {
				return err
			}
		}
		if err := os.Remove(legacy); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func (t Tunnel) ownedUnit(role string) ([]byte, bool, error) {
	unit := t.Unit(role)
	path := filepath.Join(t.UnitDir, unit)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		target, err := os.Readlink(path)
		if err != nil {
			return nil, false, err
		}
		if target == filepath.Join(t.Directory, unit) || target == filepath.Join(t.Directory, "runtime", unit) {
			return nil, true, nil
		}
	} else if info.Mode().IsRegular() {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, false, err
		}
		if strings.HasPrefix(string(data), "# Managed by tunix\n") {
			return data, true, nil
		}
	}
	return nil, false, fmt.Errorf("systemd unit %s is not managed by tunix", unit)
}

func (t Tunnel) Delete(ctx context.Context, role string, stderr io.Writer) error {
	_, exists, err := t.ownedUnit(role)
	if err != nil {
		return err
	}
	if exists {
		unit := t.Unit(role)
		if err := command(ctx, io.Discard, stderr, "systemctl", "disable", "--now", unit); err != nil {
			return err
		}
		if err := os.Remove(filepath.Join(t.UnitDir, unit)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := command(ctx, io.Discard, stderr, "systemctl", "daemon-reload"); err != nil {
			return err
		}
	}
	if role == "client" && t.Has("server") {
		return os.Remove(t.ClientConfig)
	}
	if role == "server" && t.Has("client") {
		if err := os.Remove(t.Config); err != nil {
			return err
		}
		if err := os.RemoveAll(t.Certificates); err != nil {
			return err
		}
		return os.Mkdir(t.Certificates, 0700)
	}
	return os.RemoveAll(t.Directory)
}

func (t Tunnel) Active(ctx context.Context, role string) bool {
	return command(ctx, io.Discard, io.Discard, "systemctl", "is-active", "--quiet", t.Unit(role)) == nil
}

// Starting reports a service that is active, activating, or has a queued job.
func (t Tunnel) Starting(ctx context.Context, role string) bool {
	var status strings.Builder
	if err := command(ctx, &status, io.Discard, "systemctl", "show", "--property=ActiveState", "--property=Job", t.Unit(role)); err != nil {
		return false
	}
	for _, line := range strings.Split(status.String(), "\n") {
		key, value, _ := strings.Cut(line, "=")
		switch key {
		case "ActiveState":
			if value == "active" || value == "activating" || value == "reloading" {
				return true
			}
		case "Job":
			if value != "" && value != "0" {
				return true
			}
		}
	}
	return false
}

func (t Tunnel) StartInBackground(ctx context.Context, role string, stdout, stderr io.Writer) error {
	if err := t.Register(ctx, role, stderr); err != nil {
		return err
	}
	if err := command(ctx, stdout, stderr, "systemctl", "--no-block", "start", t.Unit(role)); err != nil {
		return fmt.Errorf("queue start for %s: %w", t.Unit(role), err)
	}
	return nil
}

func (t Tunnel) Service(ctx context.Context, role, action string, stdout, stderr io.Writer) error {
	unit := t.Unit(role)
	if !t.Has(role) {
		return fmt.Errorf("missing or insecure %s configuration for %s", role, t.Name)
	}
	if action == "toggle" {
		var state strings.Builder
		_ = command(ctx, &state, io.Discard, "systemctl", "show", "--property=ActiveState", "--value", unit)
		switch strings.TrimSpace(state.String()) {
		case "active", "activating", "reloading":
			return t.Service(ctx, role, "stop", stdout, stderr)
		}
		return t.StartInBackground(ctx, role, stdout, stderr)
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
