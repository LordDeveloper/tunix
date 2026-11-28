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
	store := Store{Root: t.TempDir()}
	for _, invalid := range []string{"../escape", "bad/name", "-bad", ""} {
		if _, err := store.Create(invalid); err == nil {
			t.Errorf("accepted name %q", invalid)
		}
	}
	var group sync.WaitGroup
	for _, name := range []string{"east", "west"} {
		group.Go(func() {
			if _, err := store.Create(name); err != nil {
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
	if _, err := store.Create("east"); err == nil {
		t.Fatal("overwrote existing tunnel")
	}
}

func TestTransientServiceCommand(t *testing.T) {
	store := Store{Root: t.TempDir()}
	service, err := store.Create("alpha")
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	for _, name := range []string{"systemd-run", "systemctl"} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\nprintf '%s\\n' \"$@\"\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin)
	var output bytes.Buffer
	for _, action := range []string{"start", "status", "stop"} {
		if err := service.Service(context.Background(), action, &output, &output); err != nil {
			t.Fatal(err)
		}
	}
	for _, want := range []string{"--unit=tunix-alpha.service", "--property=StandardOutput=truncate:" + service.LinkFile, "run\nalpha\n", "status\ntunix-alpha.service", "stop\ntunix-alpha.service"} {
		if !strings.Contains(output.String(), want) {
			t.Errorf("missing %q in %s", want, output.String())
		}
	}
	if err := os.WriteFile(service.LinkFile, []byte("tunix://test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if link, err := service.JoinLink(); err != nil || link != "tunix://test" {
		t.Fatalf("link %q: %v", link, err)
	}
}
