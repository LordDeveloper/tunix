package tunnel

import (
	"log/slog"
	"net"
	"time"
)

type warningKey struct {
	role, stage string
	rule        Rule
}

func (d *diagnostics) tcpFailure(role, stage, transport string, r Rule, err error) {
	key := warningKey{role, stage, r}
	now := time.Now()
	d.warningMu.Lock()
	if d.warnings == nil {
		d.warnings = make(map[warningKey]time.Time)
	}
	previous := d.warnings[key]
	if now.Sub(previous) < 15*time.Second {
		d.warningMu.Unlock()
		return
	}
	if len(d.warnings) >= 2048 {
		for k, last := range d.warnings {
			if now.Sub(last) >= 15*time.Second {
				delete(d.warnings, k)
			}
		}
		if len(d.warnings) >= 2048 {
			d.warningMu.Unlock()
			return
		}
	}
	d.warnings[key] = now
	d.warningMu.Unlock()
	slog.Warn("TCP forwarder connection failed", "role", role, "stage", stage, "transport", transport,
		"listen", net.JoinHostPort(r.BindIP, r.Port), "target", r.Target, "proxy_v2", r.Proxy, "error", err)
}
