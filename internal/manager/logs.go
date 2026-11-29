package manager

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

func (t Tunnel) followLogs(ctx context.Context, role string, stdout, stderr io.Writer) error {
	var properties strings.Builder
	if err := command(ctx, &properties, stderr, "systemctl", "show", "--property=MainPID", "--property=InvocationID", t.Unit(role)); err != nil {
		return err
	}
	var pid, invocation string
	for _, line := range strings.Split(properties.String(), "\n") {
		key, value, _ := strings.Cut(line, "=")
		switch key {
		case "MainPID":
			pid = value
		case "InvocationID":
			invocation = value
		}
	}
	if invocation == "" || strings.Trim(invocation, "0") == "" {
		return errors.New("no process log buffer is available")
	}
	args := []string{"--no-pager", "--output=cat", "--lines=25", "_SYSTEMD_INVOCATION_ID=" + invocation}
	if n, err := strconv.ParseUint(pid, 10, 32); err == nil && n != 0 {
		args = append(args, "--follow", "_PID="+pid)
	}
	if err := command(ctx, stdout, stderr, "journalctl", args...); err != nil && ctx.Err() == nil {
		return fmt.Errorf("read process logs: %w", err)
	}
	return nil
}
