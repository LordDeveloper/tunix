package tunnel

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"sync"
	"time"

	nf "github.com/florianl/go-nfqueue/v2"
	"golang.org/x/sys/unix"
)

// The capture owns one nftables table for one explicitly configured local endpoint.
type packetCapture struct {
	local netip.AddrPort
	table string
	queue *nf.Nfqueue
	fd    int
	done  chan struct{}
	once  sync.Once
	mu    sync.RWMutex
}

func localEndpoint(addr netip.AddrPort) bool {
	if !addr.Addr().Is4() || !addr.Addr().IsGlobalUnicast() || addr.Port() == 0 {
		return false
	}
	list, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, item := range list {
		p, err := netip.ParsePrefix(item.String())
		if err == nil && p.Addr().Unmap() == addr.Addr() {
			return true
		}
	}
	return false
}

func packetUDP(b []byte) (src, dst netip.AddrPort, body []byte, ok bool) {
	if len(b) < 28 || b[0]>>4 != 4 || b[9] != 17 || binary.BigEndian.Uint16(b[6:])&0x3fff != 0 {
		return
	}
	off := int(b[0]&15) * 4
	end := int(binary.BigEndian.Uint16(b[2:]))
	if off < 20 || end > len(b) || off+8 > end {
		return
	}
	size := int(binary.BigEndian.Uint16(b[off+4:]))
	if size < 8 || off+size > end {
		return
	}
	src = netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[12:16])), binary.BigEndian.Uint16(b[off:]))
	dst = netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[16:20])), binary.BigEndian.Uint16(b[off+2:]))
	return src, dst, b[off+8 : off+size], true
}

func nftScript(script string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	if b, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nft: %w %s", err, strings.TrimSpace(string(b)))
	}
	return nil
}

func captureUDP(local netip.AddrPort, replies bool, consume func(netip.AddrPort, []byte) bool) (*packetCapture, error) {
	if !localEndpoint(local) {
		return nil, fmt.Errorf("transparent UDP needs an assigned IPv4 address at %s", local)
	}
	hook, ip, port := "input", "daddr", "dport"
	if replies {
		hook, ip, port = "postrouting", "saddr", "sport"
	}
	digest := sha256.Sum256([]byte(hook + "/" + local.String()))
	number := binary.BigEndian.Uint16(digest[:2])
	q, err := nf.Open(&nf.Config{NfQueue: number, AfFamily: unix.AF_INET, Copymode: nf.NfQnlCopyPacket, MaxPacketLen: 65535, MaxQueueLen: 1024, WriteTimeout: time.Second})
	if err != nil {
		return nil, err
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_RAW)
	if err != nil {
		q.Close()
		return nil, err
	}
	if replies {
		// Never send an injected client packet out onto a physical network,
		// even if the configured local address is later removed.
		if err = unix.SetsockoptString(fd, unix.SOL_SOCKET, unix.SO_BINDTODEVICE, "lo"); err != nil {
			q.Close()
			unix.Close(fd)
			return nil, err
		}
	}
	c := &packetCapture{local: local, table: fmt.Sprintf("tunix_udp_%x", digest[:8]), queue: q, fd: fd, done: make(chan struct{})}
	err = q.Register(context.Background(), func(a nf.Attribute) int {
		if a.PacketID == nil {
			return 0
		}
		verdict := nf.NfAccept
		if a.Payload != nil {
			src, dst, data, ok := packetUDP(*a.Payload)
			if replies {
				src, dst = dst, src
			}
			if ok && dst == local && src.Addr().IsGlobalUnicast() && src.Port() != 0 && consume(src, data) {
				verdict = nf.NfDrop
			}
		}
		if err := q.SetVerdict(*a.PacketID, verdict); err != nil {
			slog.Debug("UDP verdict failed", "error", err)
		}
		return 0
	})
	if err != nil {
		q.Close()
		unix.Close(fd)
		return nil, err
	}
	// Queue ownership prevents a second live endpoint from replacing this table.
	script := fmt.Sprintf("add table ip %s\nflush table ip %s\nadd chain ip %s packets { type filter hook %s priority 10; policy accept; }\nadd rule ip %s packets ip %s %s udp %s %d queue num %d bypass\n", c.table, c.table, c.table, hook, c.table, ip, local.Addr(), port, local.Port(), number)
	if err = nftScript(script); err != nil {
		q.Close()
		unix.Close(fd)
		return nil, err
	}
	return c, nil
}

func (c *packetCapture) close() {
	c.once.Do(func() {
		close(c.done)
		if err := nftScript("delete table ip " + c.table + "\n"); err != nil {
			slog.Warn("transparent UDP cleanup", "error", err)
		}
		c.queue.Close()
		c.mu.Lock()
		unix.Close(c.fd)
		c.fd = -1
		c.mu.Unlock()
	})
}

func (c *packetCapture) send(src, dst netip.AddrPort, data []byte) error {
	b := make([]byte, 28+len(data))
	b[0] = 0x45
	b[8] = 64
	b[9] = 17
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	copy(b[12:16], src.Addr().AsSlice())
	copy(b[16:20], dst.Addr().AsSlice())
	binary.BigEndian.PutUint16(b[20:], src.Port())
	binary.BigEndian.PutUint16(b[22:], dst.Port())
	binary.BigEndian.PutUint16(b[24:], uint16(len(data)+8))
	copy(b[28:], data)
	c.mu.RLock()
	defer c.mu.RUnlock()
	return unix.Sendto(c.fd, b, unix.MSG_DONTWAIT, &unix.SockaddrInet4{Addr: dst.Addr().As4()})
}
