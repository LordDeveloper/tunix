package manager

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

func formatCounters(details []string) string {
	values := make(map[string]string, len(details))
	for _, detail := range details {
		k, v, _ := strings.Cut(detail, "=")
		values[k] = v
	}
	var out strings.Builder
	out.WriteString("Tunnel counters")
	for _, key := range []string{"transport", "direction"} {
		if v, ok := values[key]; ok {
			fmt.Fprintf(&out, "  %s=%s", key, v)
			delete(values, key)
		}
	}
	groups := []struct {
		title, prefix string
		fields        []string
	}{
		{"Control queue", "control_queue_", []string{"occupancy=now", "high_water=peak"}},
		{"UDP send queue", "udp_send_queue_", []string{"occupancy=now", "high_water=peak"}},
		{"UDP dial queue", "udp_dial_queue_", []string{"occupancy=now", "high_water=peak"}},
		{"Rejected", "", []string{"auth_rejected=auth", "session_rejected=session", "tcp_rejected=tcp"}},
		{"Pairing", "pair_", []string{"count=count", "failures=failed", "wait_total_ns=total_wait"}},
		{"Backend dials", "backend_dial_", []string{"count=count", "failures=failed", "total_ns=total_time"}},
		{"Writes", "", []string{"slow_writes=slow"}},
		{"UDP sessions", "udp_", []string{"associations=associations", "idle_timeouts=idle_timeouts"}},
		{"UDP drops", "udp_drop_", []string{"capacity=capacity", "offline=offline", "oversize=oversize", "unavailable=unavailable"}},
	}
	for _, group := range groups {
		var metrics []string
		for _, field := range group.fields {
			suffix, label, _ := strings.Cut(field, "=")
			key := group.prefix + suffix
			value, ok := values[key]
			if !ok {
				continue
			}
			if strings.HasSuffix(key, "_ns") {
				if ns, err := strconv.ParseInt(value, 10, 64); err == nil {
					duration := time.Duration(ns)
					if duration >= time.Millisecond {
						duration = duration.Round(time.Microsecond)
					}
					value = duration.String()
				} else {
					value += "ns"
				}
			}
			metrics = append(metrics, label+"="+value)
			delete(values, key)
		}
		if len(metrics) > 0 {
			fmt.Fprintf(&out, "\n%-15s %s", group.title, strings.Join(metrics, "  "))
		}
	}
	for _, detail := range details {
		key, _, _ := strings.Cut(detail, "=")
		if _, ok := values[key]; ok {
			fmt.Fprintf(&out, "\n%-15s %s", "Other", detail)
		}
	}
	return out.String()
}
