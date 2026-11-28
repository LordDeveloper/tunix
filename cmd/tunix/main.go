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
)

var buildVersion = "dev"
var secretLink = regexp.MustCompile(`tunix://[^[:space:]"']+|eyJ2Ijoy[A-Za-z0-9+/=]+`)

func main() {
	level := slog.LevelInfo
	if os.Getenv("TUNIX_LOG_LEVEL") == "debug" {
		level = slog.LevelDebug
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level})))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := cli.New(buildVersion, os.Stdin, os.Stdout, os.Stderr).Run(ctx, os.Args[1:]); err != nil {
		slog.Error("tunix stopped", "error", secretLink.ReplaceAllString(err.Error(), "[redacted join link]"))
		if len(os.Args) > 1 && os.Args[1] == "client-run" && errors.Is(err, io.EOF) {
			os.Exit(manager.ClientRejectedStatus)
		}
		os.Exit(1)
	}
}
