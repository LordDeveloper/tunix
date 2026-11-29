package tunnel

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os/exec"
	"time"

	nf "github.com/florianl/go-nfqueue/v2"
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

func startIPv4(ctx context.Context, cancel context.CancelFunc, wire net.Conn, subnet string, client bool, timeout time.Duration, launch func(func())) error {
	local, peer, err := privatePair(subnet)
	if err != nil {
		return err
	}
	if client {
		local, peer = peer, local
	}
	key := sha256.Sum256([]byte("ipv4/" + local.String()))
	table := fmt.Sprintf("tunix_ip_%x", key[:8])
	number := binary.BigEndian.Uint16(key[:2])
	queue, err := nf.Open(&nf.Config{NfQueue: number, AfFamily: unix.AF_INET, Copymode: nf.NfQnlCopyPacket, MaxPacketLen: 65535, MaxQueueLen: 1024, WriteTimeout: time.Second})
	if err != nil {
		return err
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_RAW)
	if err != nil {
		queue.Close()
		return err
	}
	var address, route, firewall, running bool
	cleanup := func() {
		if route {
			ipRoute("route", "del", peer.String()+"/32", "dev", "lo", "src", local.String())
		}
		if firewall {
			nftScript("delete table ip " + table + "\n")
		}
		queue.Close()
		unix.Close(fd)
		if address {
			ipRoute("addr", "del", local.String()+"/32", "dev", "lo")
		}
	}
	defer func() {
		if !running {
			cleanup()
		}
	}()
	if err = unix.SetsockoptString(fd, unix.SOL_SOCKET, unix.SO_BINDTODEVICE, "lo"); err != nil {
		return err
	}
	packets := make(chan []byte, 256)
	if err = queue.Register(ctx, func(a nf.Attribute) int {
		if a.PacketID == nil {
			return 0
		}
		if a.Payload != nil && validIPv4(*a.Payload, local, peer) {
			select {
			case packets <- append([]byte(nil), (*a.Payload)...):
			default:
			}
		}
		if err := queue.SetVerdict(*a.PacketID, nf.NfDrop); err != nil && ctx.Err() == nil {
			slog.Debug("IPv4 verdict failed", "error", err)
		}
		return 0
	}); err != nil {
		return err
	}
	if err = ipRoute("addr", "add", local.String()+"/32", "dev", "lo"); err != nil {
		return err
	}
	address = true
	rules := fmt.Sprintf("add table ip %s\nflush table ip %s\nadd chain ip %s packets { type filter hook output priority 10; policy accept; }\nadd rule ip %s packets oifname \"lo\" ip saddr %s ip daddr %s queue num %d\n", table, table, table, table, local, peer, number)
	if err = nftScript(rules); err != nil {
		return err
	}
	firewall = true
	if err = ipRoute("route", "add", peer.String()+"/32", "dev", "lo", "src", local.String(), "mtu", "1400"); err != nil {
		return err
	}
	route = true
	running = true
	slog.Info("private IPv4 ready", "local_ipv4", local.String(), "gateway", peer.String())
	launch(func() {
		defer cleanup()
		defer wire.Close()
		defer cancel()
		stop := context.AfterFunc(ctx, func() { wire.Close() })
		defer stop()
		writer := make(chan struct{})
		go func() {
			defer close(writer)
			defer wire.Close()
			frame := make([]byte, 65537)
			for {
				select {
				case <-ctx.Done():
					return
				case p := <-packets:
					binary.BigEndian.PutUint16(frame, uint16(len(p)))
					copy(frame[2:], p)
					wire.SetWriteDeadline(time.Now().Add(timeout))
					if writeAll(wire, frame[:2+len(p)]) != nil {
						return
					}
				}
			}
		}()
		defer func() { wire.Close(); <-writer }()
		var header [2]byte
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
			if err := unix.Sendto(fd, b, unix.MSG_DONTWAIT, &unix.SockaddrInet4{Addr: local.As4()}); err != nil {
				slog.Debug("IPv4 delivery failed", "error", err)
			}
		}
	})
	return nil
}

func validIPv4(b []byte, src, dst netip.Addr) bool {
	return len(b) >= 20 && b[0]>>4 == 4 && int(b[0]&15)*4 >= 20 && int(b[0]&15)*4 <= len(b) &&
		int(binary.BigEndian.Uint16(b[2:])) == len(b) && [4]byte(b[12:16]) == src.As4() && [4]byte(b[16:20]) == dst.As4()
}
