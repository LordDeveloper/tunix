package cli

import "net"

func defaultServerIP() string {
	// Connecting a UDP socket selects a local route and source address. No packet is sent.
	for _, target := range []net.IP{net.IPv4(1, 1, 1, 1), net.ParseIP("2606:4700:4700::1111")} {
		conn, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: target, Port: 53})
		if err != nil {
			continue
		}
		ip := conn.LocalAddr().(*net.UDPAddr).IP
		conn.Close()
		if ip.IsGlobalUnicast() {
			return ip.String()
		}
	}

	// Hosts without a default route may still accept connections over their local network.
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}
	var ipv6 string
	for _, address := range addresses {
		ip, _, err := net.ParseCIDR(address.String())
		if err != nil || !ip.IsGlobalUnicast() {
			continue
		}
		if ip.To4() != nil {
			return ip.String()
		}
		if ipv6 == "" {
			ipv6 = ip.String()
		}
	}
	return ipv6
}
