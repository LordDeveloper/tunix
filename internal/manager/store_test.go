package manager

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/LordDeveloper/tunix/internal/tunnel"
)

func TestManagedLayout(t *testing.T) {
	store := Store{Root: t.TempDir(), UnitDir: t.TempDir()}
	for _, invalid := range []string{"../escape", "bad/name", "-bad", ""} {
		if _, err := store.Create(invalid, "tcp"); err == nil {
			t.Errorf("accepted name %q", invalid)
		}
	}
	var group sync.WaitGroup
	for _, name := range []string{"east", "west"} {
		group.Go(func() {
			if _, err := store.Create(name, "tcp"); err != nil {
				t.Error(err)
			}
		})
	}
	group.Wait()
	got, err := store.List()
	if err != nil || !reflect.DeepEqual(got, []string{"east", "west"}) {
		t.Fatalf("list: %v %v", got, err)
	}
	used := map[string]bool{}
	for _, name := range got {
		service, err := store.Open(name)
		if err != nil {
			t.Fatal(err)
		}
		if service.Directory != filepath.Join(store.Root, "tunnels", name) {
			t.Fatal(service.Directory)
		}
		ports, err := tunnel.TCPPorts(service.Config)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range ports {
			if used[p] {
				t.Errorf("duplicated default port %s", p)
			}
			used[p] = true
		}
		for _, file := range []string{service.Config, filepath.Join(service.Certificates, "identity.pem")} {
			fi, err := os.Stat(file)
			if err != nil || fi.Mode().Perm()&0077 != 0 {
				t.Fatalf("private file %s: %v %v", file, fi, err)
			}
		}
	}
	if _, err := store.Create("east", "tcp"); err == nil {
		t.Fatal("overwrote existing tunnel")
	}
}

func TestPersistentServiceCommand(t *testing.T) {
	store := Store{Root: t.TempDir(), UnitDir: t.TempDir()}
	service, err := store.Create("alpha", "tcp")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(service.Directory, service.Unit("server")), filepath.Join(service.UnitDir, service.Unit("server"))); err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	for _, name := range []string{"systemctl"} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\nprintf '%s\\n' \"$@\"\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin)
	var output bytes.Buffer
	for _, action := range []string{"start", "status", "stop"} {
		if err := service.Service(context.Background(), "server", action, &output, &output); err != nil {
			t.Fatal(err)
		}
	}
	for _, want := range []string{"start\ntunix-alpha.service", "status\ntunix-alpha.service", "stop\ntunix-alpha.service"} {
		if !strings.Contains(output.String(), want) {
			t.Errorf("missing %q in %s", want, output.String())
		}
	}
	unit, err := os.ReadFile(filepath.Join(service.UnitDir, service.Unit("server")))
	if err != nil || !strings.Contains(string(unit), "StandardOutput=null") || !strings.Contains(string(unit), " run alpha") {
		t.Fatalf("unit %s: %v", unit, err)
	}

	if stat, err := os.Lstat(filepath.Join(service.UnitDir, service.Unit("server"))); err != nil || !stat.Mode().IsRegular() {
		t.Fatalf("expected regular unit in systemd directory: %v", err)
	}
	link, err := service.JoinLink("")
	if err != nil || link == "" || !strings.HasPrefix(link, "tunix://") {
		t.Fatalf("invalid generated link: %v", err)
	}
	again, err := service.JoinLink("")
	if err != nil || again != link {
		t.Fatalf("link changed without configuration changes: %v", err)
	}
}
