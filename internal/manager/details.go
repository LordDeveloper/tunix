package manager

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"strings"

	"github.com/LordDeveloper/tunix/internal/tunnel"
)

func (t Tunnel) Details(ctx context.Context, role string, out io.Writer) error {
	if role == "server" {
		return tunnel.WriteServerDetails(t.Config, out)
	}
	var id strings.Builder
	if command(ctx, &id, io.Discard, "systemctl", "show", "--property=InvocationID", "--value", t.Unit(role)) == nil {
		invocation := strings.TrimSpace(id.String())
		if invocation != "" && strings.Trim(invocation, "0") != "" {
			var entry strings.Builder
			if command(ctx, &entry, io.Discard, "journalctl", "--no-pager", "--output=cat", "--lines=1", "--grep=private IPv4 ready", "_SYSTEMD_INVOCATION_ID="+invocation) == nil {
				var local, peer netip.Addr
				for _, field := range strings.Fields(entry.String()) {
					key, value, _ := strings.Cut(field, "=")
					switch key {
					case "local_ipv4":
						local, _ = netip.ParseAddr(value)
					case "gateway":
						peer, _ = netip.ParseAddr(value)
					}
				}
				if local.Is4() && peer.Is4() {
					fmt.Fprintf(out, "Local IPv4 (last assigned): %s\nGateway (peer): %s\n", local, peer)
					return nil
				}
			}
		}
	}
	fmt.Fprintln(out, "Private IPv4: no assignment recorded for this service invocation")
	return nil
}
