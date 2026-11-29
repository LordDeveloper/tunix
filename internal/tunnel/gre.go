package tunnel

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"log/slog"
	"net/netip"
	"strconv"
)

func greAddress(value string) bool {
	a, err := netip.ParseAddr(value)
	return err == nil && a.Is4() && a.IsGlobalUnicast()
}

func runGRE(ctx context.Context, local, peer, subnet string, client bool, ready func() error) error {
	ctx, restart := restartContext(ctx)
	defer restart.cancel()
	a, b, err := privatePair(subnet)
	if err != nil {
		return err
	}
	if client {
		a, b = b, a
	}
	digest := sha256.Sum256([]byte(local + "/" + peer + "/" + subnet))
	name := fmt.Sprintf("tg%x", digest[:6])
	key := sha256.Sum256([]byte(subnet))
	if err := ipRoute("tunnel", "add", name, "mode", "gre", "local", local, "remote", peer, "key", strconv.FormatUint(uint64(binary.BigEndian.Uint32(key[:4])), 10)); err != nil {
		return err
	}
	defer ipRoute("tunnel", "del", name)
	if err := ipRoute("addr", "add", a.String()+"/30", "dev", name); err != nil {
		return err
	}
	if err := ipRoute("link", "set", "dev", name, "up"); err != nil {
		return err
	}
	slog.Info("private IPv4 ready", "local_ipv4", a.String(), "gateway", b.String(), "transport", "gre")
	if ready != nil {
		if err := ready(); err != nil {
			return err
		}
	}
	<-ctx.Done()
	if restart.restarting.Load() {
		return ErrRestart
	}
	return nil
}
