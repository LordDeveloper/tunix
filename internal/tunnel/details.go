package tunnel

import (
	"fmt"
	"io"
	"net"
)

func WriteServerDetails(path string, out io.Writer) error {
	cfg, err := loadConfig(path)
	if err != nil {
		return err
	}
	if cfg.IPv4Subnet == "" {
		fmt.Fprintln(out, "Private IPv4: disabled")
	} else {
		local, peer, err := privatePair(cfg.IPv4Subnet)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "Local IPv4: %s\nGateway (peer): %s\n", local, peer)
	}
	if cfg.Transport == "gre" {
		fmt.Fprintf(out, "GRE endpoints: %s -> %s\n", cfg.GRELocal, cfg.GREPeer)
		return nil
	}
	fmt.Fprintf(out, "Tunnel listener: %s (%s)\n", cfg.Listen, cfg.Transport)
	fmt.Fprintln(out, "Configured forwarders:")
	if len(cfg.Rules) == 0 {
		fmt.Fprintln(out, "  None")
	}
	for _, r := range cfg.Rules {
		fmt.Fprintf(out, "  %s %s -> %s", r.Network, net.JoinHostPort(r.BindIP, r.Port), r.Target)
		if r.Proxy {
			fmt.Fprint(out, " (PROXY v2)")
		}
		if r.Transparent {
			fmt.Fprint(out, " (transparent)")
		}
		fmt.Fprintln(out)
	}
	return nil
}
