package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"regexp"
	"syscall"

	"github.com/LordDeveloper/tunix/internal/cli"
)

var buildVersion = "dev"
var secretLink = regexp.MustCompile(`tunix://[^[:space:]"']+`)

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
		os.Exit(1)
	}
}
