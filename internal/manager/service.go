package manager

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"

	"golang.org/x/sys/unix"
)

func (t Tunnel) Service(ctx context.Context, action string, stdout, stderr io.Writer) error {
	unit := "tunix-" + t.Name + ".service"
	var cmd *exec.Cmd
	switch action {
	case "start":
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		exe, err = filepath.EvalSymlinks(exe)
		if err != nil {
			return err
		}
		fd, err := unix.Open(t.LinkFile, unix.O_WRONLY|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0600)
		if err != nil {
			return err
		}
		f := os.NewFile(uintptr(fd), t.LinkFile)
		info, err := f.Stat()
		if err != nil || !info.Mode().IsRegular() {
			f.Close()
			return fmt.Errorf("invalid join link file %s", t.LinkFile)
		}
		err = f.Chmod(0600)
		closeErr := f.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
		cmd = exec.CommandContext(ctx, "systemd-run", "--collect", "--unit="+unit,
			"--property=Type=exec", "--property=UMask=0077", "--property=StandardOutput=truncate:"+t.LinkFile,
			"--property=StandardError=journal", "--", exe, "run", t.Name)
	case "stop":
		cmd = exec.CommandContext(ctx, "systemctl", "--no-pager", "stop", unit)
	case "status":
		cmd = exec.CommandContext(ctx, "systemctl", "--no-pager", "status", unit)
	default:
		return fmt.Errorf("unknown service action %q", action)
	}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s %s using systemd: %w", action, t.Name, err)
	}
	return nil
}
