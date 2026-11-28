package tunnel

import (
	"encoding/binary"
	"net"
)

func proxyHeader(c net.Conn) []byte {
	src := c.RemoteAddr().(*net.TCPAddr)
	dst := c.LocalAddr().(*net.TCPAddr)
	b := []byte{13, 10, 13, 10, 0, 13, 10, 'Q', 'U', 'I', 'T', 10, 0x21, 0x21, 0, 36}
	if s, d := src.IP.To4(), dst.IP.To4(); s != nil && d != nil {
		b[13], b[15] = 0x11, 12
		b = append(b, s...)
		b = append(b, d...)
	} else {
		b = append(b, src.IP.To16()...)
		b = append(b, dst.IP.To16()...)
	}
	b = binary.BigEndian.AppendUint16(b, uint16(src.Port))
	return binary.BigEndian.AppendUint16(b, uint16(dst.Port))
}
