package tunnel

import (
	"log/slog"
	"net"

	"golang.org/x/sys/unix"
)

func tcpStats(c *net.TCPConn, transport, carrier, direction string) func() {
	raw, err := c.SyscallConn()
	if err != nil {
		return func() {}
	}
	sample := func() *unix.TCPInfo {
		var info *unix.TCPInfo
		_ = raw.Control(func(fd uintptr) { info, _ = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO) })
		return info
	}
	start := sample()
	return func() {
		end := sample()
		if start != nil && end != nil {
			slog.Debug("carrier TCP statistics", "transport", transport, "carrier", carrier, "direction", direction, "tcp_rtt_us", end.Rtt, "tcp_retransmissions_delta", end.Total_retrans-start.Total_retrans)
		}
	}
}
