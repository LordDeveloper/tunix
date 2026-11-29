package tunnel

import (
	"encoding/binary"
	"sync"
)

type ipv4Frame struct {
	packet   []byte
	sequence uint64
}

// Duplicate small echo and DNS packets. Fragments and bulk traffic use one carrier.
func latencyPacket(packet []byte) bool {
	if len(packet) > 512 || binary.BigEndian.Uint16(packet[6:])&0x3fff != 0 {
		return false
	}
	offset := int(packet[0]&15) * 4
	switch packet[9] {
	case 1:
		return len(packet) >= offset+8 && (packet[offset] == 0 || packet[offset] == 8)
	case 17:
		return len(packet) >= offset+8 && (binary.BigEndian.Uint16(packet[offset:]) == 53 || binary.BigEndian.Uint16(packet[offset+2:]) == 53)
	default:
		return false
	}
}

type ipv4Dedup struct {
	mu     sync.Mutex
	newest uint64
	seen   [4096]uint64
}

// Accept the first copy, including reordered packets within the receive window.
func (d *ipv4Dedup) accept(sequence uint64) bool {
	if sequence == 0 {
		return true
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.newest > sequence && d.newest-sequence >= uint64(len(d.seen)) {
		return false
	}
	index := sequence % uint64(len(d.seen))
	if d.seen[index] == sequence {
		return false
	}
	d.seen[index] = sequence
	d.newest = max(d.newest, sequence)
	return true
}
