package tunnel

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

func privatePair(subnet string) (netip.Addr, netip.Addr, error) {
	p, err := netip.ParsePrefix(subnet)
	if err != nil || p.Bits() != 30 || !p.Addr().Is4() || !p.Addr().IsPrivate() || p != p.Masked() {
		return netip.Addr{}, netip.Addr{}, errors.New("ipv4_subnet must be a private IPv4 /30 network address")
	}
	a := p.Addr().Next()
	return a, a.Next(), nil
}

func ipRoute(args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if b, err := exec.CommandContext(ctx, "ip", append([]string{"-4"}, args...)...).CombinedOutput(); err != nil {
		return fmt.Errorf("ip %v: %w: %s", args, err, b)
	}
	return nil
}

func startIPv4(ctx context.Context, cancel context.CancelFunc, lanes []net.Conn, subnet string, client bool, timeout time.Duration, launch func(func())) error {
	local, peer, err := privatePair(subnet)
	if err != nil {
		return err
	}
	if client {
		local, peer = peer, local
	}
	iface, err := openTunnelDevice()
	if err != nil {
		return err
	}
	if err := ipRoute("addr", "add", local.String()+"/30", "dev", iface.name); err != nil {
		iface.Close()
		return err
	}
	if err := ipRoute("link", "set", "dev", iface.name, "mtu", "1400", "up"); err != nil {
		iface.Close()
		return err
	}
	redundant := len(lanes) == ipv4LaneCount
	var received ipv4Dedup
	queues := make([]chan ipv4Frame, len(lanes))
	for i := range queues {
		queues[i] = make(chan ipv4Frame, 64)
	}
	slog.Info("private IPv4 ready", "local_ipv4", local.String(), "gateway", peer.String(), "carriers", len(lanes))
	launch(func() {
		defer iface.Close()
		stop := context.AfterFunc(ctx, func() { iface.Close() })
		defer stop()
		var workers sync.WaitGroup
		for i, wire := range lanes {
			packets := queues[i]
			var dedup *ipv4Dedup
			if redundant && i < 2 {
				dedup = &received
			}
			workers.Go(func() { relayIPv4(ctx, cancel, wire, packets, timeout, iface, local, peer, dedup) })
		}
		workers.Go(func() {
			defer cancel()
			var buffer [65535]byte
			var sequence uint64
			for ctx.Err() == nil {
				n, err := iface.Read(buffer[:])
				if err != nil {
					return
				}
				packet := buffer[:n]
				if !validIPv4(packet, local, peer) {
					continue
				}
				primary := queues[ipv4Lane(packet, len(lanes))]
				if redundant && latencyPacket(packet) {
					if len(queues[0]) == cap(queues[0]) && len(queues[1]) == cap(queues[1]) {
						continue
					}
					sequence++
					frame := ipv4Frame{packet: append([]byte(nil), packet...), sequence: sequence}
					for _, queue := range queues[:2] {
						select {
						case queue <- frame:
						default:
						}
					}
				} else if len(primary) < cap(primary) {
					primary <- ipv4Frame{packet: append([]byte(nil), packet...)}
				}
			}
		})
		workers.Wait()
	})
	return nil
}

func relayIPv4(ctx context.Context, cancel context.CancelFunc, wire net.Conn, packets <-chan ipv4Frame, timeout time.Duration, iface *tunnelDevice, local, peer netip.Addr, dedup *ipv4Dedup) {

	defer wire.Close()
	defer cancel()
	stop := context.AfterFunc(ctx, func() { wire.Close() })
	defer stop()
	writer := make(chan struct{})
	go func() {
		defer close(writer)
		defer wire.Close()
		headerSize := 2
		if dedup != nil {
			headerSize += 8
		}
		frame := make([]byte, 65535+headerSize)
		for {
			select {
			case <-ctx.Done():
				return
			case p := <-packets:
				binary.BigEndian.PutUint16(frame, uint16(len(p.packet)))
				if dedup != nil {
					binary.BigEndian.PutUint64(frame[2:10], p.sequence)
				}
				copy(frame[headerSize:], p.packet)
				wire.SetWriteDeadline(time.Now().Add(timeout))
				if writeAll(wire, frame[:headerSize+len(p.packet)]) != nil {
					return
				}
			}
		}
	}()
	defer func() { wire.Close(); <-writer }()
	headerSize := 2
	if dedup != nil {
		headerSize += 8
	}
	header := make([]byte, headerSize)
	packet := make([]byte, 65535)
	for {
		if _, err := io.ReadFull(wire, header[:]); err != nil {
			return
		}
		b := packet[:binary.BigEndian.Uint16(header[:])]
		if _, err := io.ReadFull(wire, b); err != nil {
			return
		}
		if !validIPv4(b, peer, local) {
			return
		}
		if dedup != nil && !dedup.accept(binary.BigEndian.Uint64(header[2:])) {
			continue
		}
		if _, err := iface.Write(b); err != nil {
			return
		}
	}
}

func validIPv4(b []byte, src, dst netip.Addr) bool {
	return len(b) >= 20 && b[0]>>4 == 4 && int(b[0]&15)*4 >= 20 && int(b[0]&15)*4 <= len(b) &&
		int(binary.BigEndian.Uint16(b[2:])) == len(b) && [4]byte(b[12:16]) == src.As4() && [4]byte(b[16:20]) == dst.As4()
}

const ipv4LaneCount = 6

// Reserve one carrier for ICMP. Keep transport flows on a stable carrier.
func ipv4Lane(packet []byte, count int) int {
	if count <= 1 || packet[9] == 1 {
		return 0
	}
	offset := int(packet[0]&15) * 4
	protocol := packet[9]
	key := uint32(protocol)
	if binary.BigEndian.Uint16(packet[6:])&0x3fff != 0 {
		key = key<<16 | uint32(binary.BigEndian.Uint16(packet[4:]))
	} else if (protocol == 6 || protocol == 17) && len(packet) >= offset+4 {
		source := uint32(binary.BigEndian.Uint16(packet[offset:]))
		target := uint32(binary.BigEndian.Uint16(packet[offset+2:]))
		key = min(source, target)<<16 | max(source, target)
	}
	key ^= key >> 16
	key *= 0x7feb352d
	key ^= key >> 15
	first := 1
	if count == ipv4LaneCount {
		first = 2
	}
	return first + int(key%uint32(count-first))
}

type tunnelDevice struct {
	*os.File
	name string
}

func openTunnelDevice() (*tunnelDevice, error) {
	request, err := unix.NewIfreq("tunix%d")
	if err != nil {
		return nil, err
	}
	request.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("open TUN: %w", err)
	}
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, request); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("configure TUN: %w", err)
	}
	return &tunnelDevice{File: os.NewFile(uintptr(fd), "/dev/net/tun"), name: request.Name()}, nil
}
