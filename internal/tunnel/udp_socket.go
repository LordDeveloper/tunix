package tunnel

import (
	"net"
	"net/netip"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

type capturedUDP struct {
	peer netip.AddrPort
	body []byte
}
type publicUDP struct {
	capture *packetCapture
	packets chan capturedUDP
	*net.UDPConn
	v4 *ipv4.PacketConn
	v6 *ipv6.PacketConn
}

type udpDestination struct {
	ip      netip.Addr
	ifIndex int
}

func newPublicUDP(conn *net.UDPConn, network string, wildcard bool) (*publicUDP, error) {
	p := &publicUDP{UDPConn: conn}
	if !wildcard {
		return p, nil
	}
	if network == "udp4" {
		p.v4 = ipv4.NewPacketConn(conn)
		return p, p.v4.SetControlMessage(ipv4.FlagDst|ipv4.FlagInterface, true)
	}
	p.v6 = ipv6.NewPacketConn(conn)
	return p, p.v6.SetControlMessage(ipv6.FlagDst|ipv6.FlagInterface, true)
}

func (p *publicUDP) read(b []byte) (int, netip.AddrPort, udpDestination, error) {
	var dest udpDestination
	if p.capture != nil {
		select {
		case packet := <-p.packets:
			return copy(b, packet.body), packet.peer, udpDestination{ip: p.capture.local.Addr()}, nil
		case <-p.capture.done:
			return 0, netip.AddrPort{}, dest, net.ErrClosed
		}
	}
	switch {
	case p.v4 != nil:
		n, cm, peer, err := p.v4.ReadFrom(b)
		if err != nil {
			return n, netip.AddrPort{}, dest, err
		}
		if cm != nil {
			dest.ip, _ = netip.AddrFromSlice(cm.Dst)
			dest.ip = dest.ip.Unmap()
			dest.ifIndex = cm.IfIndex
		}
		return n, peer.(*net.UDPAddr).AddrPort(), dest, nil
	case p.v6 != nil:
		n, cm, peer, err := p.v6.ReadFrom(b)
		if err != nil {
			return n, netip.AddrPort{}, dest, err
		}
		if cm != nil {
			dest.ip, _ = netip.AddrFromSlice(cm.Dst)
			dest.ifIndex = cm.IfIndex
		}
		return n, peer.(*net.UDPAddr).AddrPort(), dest, nil
	default:
		n, peer, err := p.ReadFromUDPAddrPort(b)
		return n, peer, dest, err
	}
}

func (p *publicUDP) reply(b []byte, peer netip.AddrPort, dest udpDestination) error {
	if p.capture != nil {
		return p.capture.send(p.capture.local, peer, b)
	}
	// Multicast or broadcast destinations cannot be used as a reply source.
	if !dest.ip.IsValid() || dest.ip.IsMulticast() || dest.ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		_, err := p.WriteToUDPAddrPort(b, peer)
		return err
	}
	if p.v4 != nil {
		_, err := p.v4.WriteTo(b, &ipv4.ControlMessage{Src: net.IP(dest.ip.AsSlice())}, net.UDPAddrFromAddrPort(peer))
		return err
	}
	if p.v6 != nil {
		cm := ipv6.ControlMessage{Src: net.IP(dest.ip.AsSlice())}
		if dest.ip.IsLinkLocalUnicast() {
			cm.IfIndex = dest.ifIndex
		}
		_, err := p.v6.WriteTo(b, &cm, net.UDPAddrFromAddrPort(peer))
		return err
	}
	_, err := p.WriteToUDPAddrPort(b, peer)
	return err
}

func (p *publicUDP) Close() error {
	if p.capture != nil {
		p.capture.close()
		return nil
	}
	return p.UDPConn.Close()
}
