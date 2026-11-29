package tunnel

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"path/filepath"
)

// Layout holds private storage for a managed tunnel.
type Layout struct {
	Name         string
	KeyDirectory string
}

func configured(config string, layout Layout) (Settings, error) {
	cfg, err := loadConfig(config)
	if err != nil {
		return cfg, err
	}
	cfg.CertDir = layout.KeyDirectory
	cfg.Name = layout.Name
	if cfg.CertDir == "" {
		cfg.CertDir = filepath.Dir(config)
	}
	return cfg, nil
}

func ValidateServerConfig(config string, layout Layout) error {
	_, err := configured(config, layout)
	return err
}

func JoinLink(config string, layout Layout, override string) (string, error) {
	cfg, err := configured(config, layout)
	if err != nil {
		return "", err
	}
	j, _, err := identity(cfg)
	if err != nil {
		return "", err
	}
	if cfg.Transport == "gre" && override != "" {
		return "", fmt.Errorf("GRE endpoints are set in server.yaml")
	}
	if override != "" {
		if err := endpoint(override, false); err != nil {
			return "", fmt.Errorf("link endpoint: %w", err)
		}
		j.Endpoint = override
	}
	return j.link(), nil
}

func Run(ctx context.Context, config string, layout Layout, stdout io.Writer, ready func() error) error {
	cfg, err := configured(config, layout)
	if err != nil {
		return err
	}
	if cfg.Transport == "gre" {
		j, _, _ := identity(cfg)
		return runGRE(ctx, cfg.GRELocal, cfg.GREPeer, cfg.IPv4Subnet, false, func() error {
			if _, err := fmt.Fprintln(stdout, j.link()); err != nil {
				return err
			}
			if ready != nil {
				return ready()
			}
			return nil
		})
	}
	srv, err := bindServer(cfg)
	if err != nil {
		return err
	}
	slog.Info("server ready", "listen", cfg.Listen, "transport", cfg.Transport, "carrier", defaultCarrier)

	if _, err = fmt.Fprintln(stdout, srv.join.link()); err != nil {
		srv.closeListeners()
		return err
	}
	ctx, restart := restartContext(ctx)
	defer restart.cancel()
	srv.restart = restart
	srv.start(ctx)
	if ready != nil {
		if err := ready(); err != nil {
			restart.cancel()
			srv.stop()
			return err
		}
	}
	<-ctx.Done()
	srv.stop()
	srv.stats.report(cfg.Transport, "server", 0, 0, 0)
	if restart.restarting.Load() {
		return ErrRestart
	}
	return nil
}

func Connect(ctx context.Context, link string) error {
	j, err := decodeJoin(link)
	if err != nil {
		return err
	}
	return runClient(ctx, j)
}

// TCPPorts reports the TCP ports reserved by a configuration.
func TCPPorts(path string) ([]string, error) {
	c, err := loadConfig(path)
	if err != nil {
		return nil, err
	}
	if c.Transport == "gre" {
		return nil, nil
	}
	_, p, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return nil, err
	}
	p, err = port(p)
	if err != nil {
		return nil, err
	}
	ports := []string{p}
	for _, r := range c.Rules {
		if r.Network == "tcp" {
			ports = append(ports, r.Port)
		}
	}
	return ports, nil
}
