package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"regexp"
	"syscall"
)

var secretLink = regexp.MustCompile(`tunix://[^[:space:]"']+`)

func main() {
	level := slog.LevelInfo
	if os.Getenv("TUNIX_LOG_LEVEL") == "debug" {
		level = slog.LevelDebug
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level})))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := command(ctx, os.Args[1:], os.Stdout); err != nil {
		slog.Error("tunix stopped", "error", secretLink.ReplaceAllString(err.Error(), "[redacted join link]"))
		os.Exit(1)
	}
}

func command(ctx context.Context, args []string, stdout io.Writer) error {
	usage := errors.New("usage: tunix run -c server.yaml | tunix join '<link>' | tunix update | tunix version")
	if len(args) == 0 {
		return usage
	}
	switch args[0] {
	case "version":
		if len(args) != 1 {
			return usage
		}
		_, err := fmt.Fprintln(stdout, buildVersion)
		return err
	case "update":
		if len(args) != 1 {
			return usage
		}
		return selfUpdate(ctx, stdout)
	case "run":
		flags := flag.NewFlagSet("run", flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		path := flags.String("c", "", "server configuration")
		if flags.Parse(args[1:]) != nil || *path == "" || flags.NArg() != 0 {
			return usage
		}
		cfg, err := loadConfig(*path)
		if err != nil {
			return err
		}
		srv, err := bindServer(cfg)
		if err != nil {
			return err
		}
		slog.Info("server ready", "listen", cfg.Listen, "transport", cfg.Transport, "carrier", cfg.Carrier.Type, "certificate_mode", cfg.Carrier.Certificate)
		for _, r := range cfg.Rules {
			slog.Info("forwarder ready", "network", r.Network, "rule", r.Port, "destination", r.Target, "proxy_v2", r.Proxy)
		}
		if _, err = fmt.Fprintln(stdout, srv.join.link()); err != nil {
			srv.closeListeners()
			return err
		}
		srv.start(ctx)
		<-ctx.Done()
		srv.stop()
		srv.stats.report(cfg.Transport, "server", 0, 0, 0)
		return nil
	case "join":
		if len(args) != 2 {
			return usage
		}
		join, err := decodeJoin(args[1])
		if err != nil {
			return err
		}
		return runClient(ctx, join)
	default:
		return usage
	}
}
