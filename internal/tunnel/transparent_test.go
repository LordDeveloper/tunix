package tunnel

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func TestTransparentMapping(t *testing.T) {
	for _, endpoint := range []string{"udp://500?transparent=1", "udp://192.0.2.1:500=127.0.0.1:500?transparent=1", "tcp://192.0.2.1:500=198.51.100.1:500?transparent=1"} {
		if _, err := parseRule(endpoint); err == nil {
			t.Fatalf("accepted %s", endpoint)
		}
	}
	r, err := parseRule("udp://192.0.2.1:500=198.51.100.1:500?transparent=1")
	if err != nil || !r.Transparent {
		t.Fatal(err)
	}
	peer := netip.MustParseAddrPort("192.0.2.2:62000")
	if idPeer(peerID(500, peer)) != peer {
		t.Fatal("peer round trip")
	}
}
func TestCapturePacketBounds(t *testing.T) {
	b := make([]byte, 29)
	b[0] = 0x45
	b[9] = 17
	b[28] = 42
	binary.BigEndian.PutUint16(b[2:], 29)
	binary.BigEndian.PutUint16(b[24:], 9)
	_, _, body, ok := packetUDP(b)
	if !ok || len(body) != 1 || body[0] != 42 {
		t.Fatal("payload")
	}
	for n := range len(b) {
		if _, _, _, ok := packetUDP(b[:n]); ok {
			t.Fatal("accepted truncated datagram")
		}
	}
	b[6] = 0x20
	if _, _, _, ok := packetUDP(b); ok {
		t.Fatal("accepted fragment")
	}
}
