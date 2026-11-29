package tunnel

import (
	"encoding/binary"
	"testing"
)

func TestIPv4LaneSelection(t *testing.T) {
	packet := make([]byte, 24)
	packet[0] = 0x45
	packet[9] = 1
	if ipv4Lane(packet, ipv4LaneCount) != 0 {
		t.Fatal("ICMP did not get the reserved carrier")
	}
	packet[9] = 6
	binary.BigEndian.PutUint16(packet[20:], 1234)
	seen := map[int]bool{}
	for port := uint16(2000); port < 2048; port++ {
		binary.BigEndian.PutUint16(packet[20:], 1234)
		binary.BigEndian.PutUint16(packet[22:], port)
		lane := ipv4Lane(packet, ipv4LaneCount)
		if lane < 2 {
			t.Fatal("TCP used the ICMP carrier")
		}
		seen[lane] = true
		binary.BigEndian.PutUint16(packet[20:], port)
		binary.BigEndian.PutUint16(packet[22:], 1234)
		if ipv4Lane(packet, ipv4LaneCount) != lane || ipv4Lane(packet, 1) != 0 {
			t.Fatal("inconsistent flow assignment")
		}
	}
	if len(seen) != ipv4LaneCount-2 {
		t.Fatal("flows did not use all data carriers")
	}
}

func TestIPv4DedupReordering(t *testing.T) {
	var d ipv4Dedup
	for _, number := range []uint64{3, 1, 2, 4097, 4098} {
		if !d.accept(number) || d.accept(number) {
			t.Fatalf("sequence %d must be accepted exactly once", number)
		}
	}
	if d.accept(1) {
		t.Fatal("expired duplicate accepted")
	}
	if !d.accept(0) || !d.accept(0) {
		t.Fatal("ordinary packets must not be deduplicated")
	}
}
