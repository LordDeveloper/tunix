package cli

import (
	"context"
	"fmt"

	"github.com/LordDeveloper/tunix/internal/manager"
	"golang.org/x/sys/unix"
)

func (s screen) viewLogs(ctx context.Context, t manager.Tunnel, role string) error {
	if s.terminal == nil {
		return t.Service(ctx, role, "logs", s.app.out, s.app.errOut)
	}
	fd := int(s.terminal.Fd())
	old, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return err
	}
	current := *old
	current.Lflag &^= unix.ICANON | unix.ECHO | unix.ISIG
	current.Cc[unix.VMIN] = 1
	current.Cc[unix.VTIME] = 0
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, &current); err != nil {
		return err
	}
	defer unix.IoctlSetTermios(fd, unix.TCSETS, old)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	fmt.Fprintln(s.app.out, "Process logs • last 25 lines • q to return")
	done := make(chan struct{})
	go func() {
		defer close(done)
		for s.awaitInput(ctx) == nil && ctx.Err() == nil {
			b, err := s.input.ReadByte()
			if err != nil || b == 'q' || b == 3 {
				cancel()
				return
			}
		}
	}()
	err = t.Service(ctx, role, "logs", s.app.out, s.app.errOut)
	cancel()
	<-done
	return err
}
