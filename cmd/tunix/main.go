package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"regexp"
	"syscall"

	"github.com/LordDeveloper/tunix/internal/cli"
	"github.com/LordDeveloper/tunix/internal/manager"
	"github.com/LordDeveloper/tunix/internal/tunnel"
)

var buildVersion = "dev"
var secretLink = regexp.MustCompile(`tunix://[^[:space:]"']+|eyJ2Ijo[yz0][A-Za-z0-9+/=]+`)

func main() {
	level := slog.LevelInfo
	if os.Getenv("TUNIX_LOG_LEVEL") == "debug" {
		level = slog.LevelDebug
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level})))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if len(os.Args) > 1 && (os.Args[1] == "run" || os.Args[1] == "client-run") {
		restart := make(chan os.Signal, 1)
		signal.Notify(restart, syscall.SIGUSR1)
		defer signal.Stop(restart)
		ctx = tunnel.WithRestartRequests(ctx, restart)
	}
	if err := cli.New(buildVersion, os.Stdin, os.Stdout, os.Stderr).Run(ctx, os.Args[1:]); err != nil {
		if errors.Is(err, tunnel.ErrRestart) {
			os.Exit(manager.RestartStatus)
		}
		slog.Error("tunix stopped", "error", secretLink.ReplaceAllString(err.Error(), "[redacted join link]"))
		if len(os.Args) > 1 && os.Args[1] == "client-run" && errors.Is(err, io.EOF) {
			os.Exit(manager.ClientRejectedStatus)
		}
		os.Exit(1)
	}
}
