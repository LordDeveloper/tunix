package tunnel

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"strings"
)

// Layout holds private storage for a managed tunnel.
type Layout struct {
	Name         string
	Certificates string
}

func configured(config string, layout Layout) (Settings, error) {
	cfg, err := loadConfig(config)
	if err != nil {
		return cfg, err
	}
	cfg.CertDir = layout.Certificates
	cfg.Name = layout.Name
	if cfg.CertDir == "" {
		cfg.CertDir = filepath.Join(filepath.Dir(config), "certificates")
	}
	if layout.Name != "" && cfg.Carrier.Certificate == "public" {
		cfg.Carrier.CertFile, err = localCertificate(config, cfg.CertDir, cfg.Carrier.CertFile)
		if err != nil {
			return cfg, fmt.Errorf("carrier.cert_file: %w", err)
		}
		cfg.Carrier.KeyFile, err = localCertificate(config, cfg.CertDir, cfg.Carrier.KeyFile)
		if err != nil {
			return cfg, fmt.Errorf("carrier.key_file: %w", err)
		}
	}
	return cfg, nil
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
	srv, err := bindServer(cfg)
	if err != nil {
		return err
	}
	slog.Info("server ready", "listen", cfg.Listen, "transport", cfg.Transport, "carrier", cfg.Carrier.Type, "certificate_mode", cfg.Carrier.Certificate)
	for _, r := range cfg.Rules {
		slog.Info("forwarder ready", "network", r.Network, "rule", net.JoinHostPort(r.BindIP, r.Port), "destination", r.Target, "proxy_v2", r.Proxy)
	}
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

func localCertificate(config, directory, value string) (string, error) {
	if !filepath.IsAbs(value) {
		value = filepath.Join(filepath.Dir(config), value)
	}
	root, err := filepath.EvalSymlinks(directory)
	if err != nil {
		return "", err
	}
	target, err := filepath.EvalSymlinks(value)
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(root, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("must resolve inside %s", directory)
	}
	return target, nil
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
