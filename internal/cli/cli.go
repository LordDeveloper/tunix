package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/LordDeveloper/tunix/internal/manager"
	"github.com/LordDeveloper/tunix/internal/release"
	"github.com/LordDeveloper/tunix/internal/tunnel"
)

var usage = errors.New("usage: tunix run NAME | tunix run -c server.yaml | tunix join '<link>' | tunix create NAME [tcp|tcpmux [IPV4_SUBNET]] | tunix list | tunix service start|stop|restart | tunix start|stop|status|logs NAME | tunix restart NAME [server|client] | tunix link NAME [HOST:PORT] | tunix tls generate NAME [--rotate] | tunix update | tunix version")

type App struct {
	version     string
	store       manager.Store
	in          io.Reader
	out, errOut io.Writer
}

func New(version string, in io.Reader, out, errOut io.Writer) *App {
	return &App{version: version, store: manager.Store{Root: manager.DefaultRoot}, in: in, out: out, errOut: errOut}
}
func (a *App) Run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return a.menu(ctx)
	}
	switch args[0] {
	case "version":
		if len(args) != 1 {
			return usage
		}
		_, err := fmt.Fprintln(a.out, a.version)
		return err
	case "update":
		if len(args) != 1 {
			return usage
		}
		return release.Update(ctx, a.out, a.version)
	case "run":
		if len(args) == 2 && args[1] != "" && args[1][0] != '-' {
			t, err := a.store.Open(args[1])
			if err != nil {
				return err
			}
			if !t.Has("server") {
				return errors.New("missing or insecure server configuration")
			}
			return tunnel.Run(ctx, t.Config, t.Layout(), a.out, manager.NotifyReady)
		}
		flags := flag.NewFlagSet("run", flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		path := flags.String("c", "", "server configuration")
		if flags.Parse(args[1:]) != nil || *path == "" || flags.NArg() != 0 {
			return usage
		}
		return tunnel.Run(ctx, *path, tunnel.Layout{}, a.out, nil)
	case "join":
		if len(args) != 2 {
			return usage
		}
		name, data, err := tunnel.CacheLink(args[1])
		if err != nil {
			return err
		}
		if name == "" {
			return tunnel.Connect(ctx, args[1])
		}
		t, unlock, err := a.store.CacheClient(ctx, name, data)
		if err != nil {
			return err
		}
		defer unlock()
		if err := t.StartInBackground(ctx, "client", io.Discard, io.Discard); err != nil {
			return err
		}
		_, err = fmt.Fprintf(a.out, "Client joined to %s tunnel\n", name)
		return err
	case "client-run":
		if len(args) != 2 {
			return usage
		}
		t, err := a.store.Open(args[1])
		if err != nil {
			return err
		}
		data, err := t.ReadClient()
		if err != nil {
			return err
		}
		return tunnel.ConnectCached(ctx, t.Name, data, manager.NotifyReady)
	case "create":
		if len(args) < 2 || len(args) > 4 {
			return usage
		}
		transport := "tcp"
		if len(args) >= 3 {
			transport = args[2]
		}
		return a.create(ctx, args[1], transport, "", "", args[min(3, len(args)):]...)
	case "service":
		if len(args) != 2 {
			return usage
		}
		return a.allServices(ctx, args[1])
	case "list":
		if len(args) != 1 {
			return usage
		}
		names, err := a.store.List()
		if err != nil {
			return err
		}
		for _, name := range names {
			if _, err := fmt.Fprintln(a.out, name); err != nil {
				return err
			}
		}
		return nil
	case "tls":
		if (len(args) != 3 && (len(args) != 4 || args[3] != "--rotate")) || args[1] != "generate" {
			return usage
		}
		t, err := a.store.Open(args[2])
		if err != nil {
			return err
		}
		generate := tunnel.GenerateTLS
		if len(args) == 4 {
			generate = tunnel.RotateTLS
		}
		fingerprint, err := generate(t.Certificates)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(a.out, "TLS identity: %s/identity.pem\nSHA-256: %s\n", t.Certificates, fingerprint)
		return err
	case "restart":
		if len(args) != 2 && (len(args) != 3 || (args[2] != "server" && args[2] != "client")) {
			return usage
		}
		t, err := a.store.Open(args[1])
		if err != nil {
			return err
		}
		role := "server"
		if len(args) == 3 {
			role = args[2]
		} else if !t.Has(role) && t.Has("client") {
			role = "client"
		}
		return t.Service(ctx, role, "restart", a.out, a.errOut)
	case "start", "stop", "status", "logs", "link":
		if len(args) != 2 && (args[0] != "link" || len(args) != 3 || args[2] == "") {
			return usage
		}
		t, err := a.store.Open(args[1])
		if err != nil {
			return err
		}
		if args[0] == "link" {
			override := ""
			if len(args) == 3 {
				override = args[2]
			}
			link, err := t.JoinLink(override)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(a.out, link)
			return err
		}
		role := "server"
		if !t.Has(role) && t.Has("client") {
			role = "client"
		}
		if args[0] == "status" {
			if err := t.Details(ctx, role, a.out); err != nil {
				return err
			}
		}
		return t.Service(ctx, role, args[0], a.out, a.errOut)
	default:
		return usage
	}
}

func (a *App) create(ctx context.Context, name, transport, port, host string, ipv4Subnet ...string) error {
	t, err := a.store.CreateWithOptions(name, transport, port, host, ipv4Subnet...)
	if err != nil {
		return err
	}
	if err := t.Service(ctx, "server", "start", io.Discard, a.errOut); err != nil {
		return err
	}
	link, err := t.JoinLink("")
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(a.out, "Tunnel %s created.\nJoin link: %s\n", t.Name, link)
	return err
}
