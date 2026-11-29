package release

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInstallLatest(t *testing.T) {
	tag := "v1.0.1"
	const asset = "tunix-linux-amd64"
	const binary = "new binary"
	for _, scenario := range []string{"valid", "api forbidden", "asset forbidden", "invalid checksum", "already current"} {
		t.Run(scenario, func(t *testing.T) {
			requests := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/latest":
					if scenario == "api forbidden" {
						http.Error(w, "forbidden", http.StatusForbidden)
						return
					}
					fmt.Fprintf(w, `{"tag_name":%q}`, tag)
				case "/releases/latest":
					http.Redirect(w, r, "/releases/tag/"+tag, http.StatusFound)
				case "/" + tag + "/SHA256SUMS":
					requests++
					b := binary
					if scenario == "invalid checksum" {
						b = "tampered"
					}
					fmt.Fprintf(w, "%x  %s\n", sha256.Sum256([]byte(b)), asset)
				case "/" + tag + "/" + asset:
					requests++
					if scenario == "asset forbidden" {
						http.Error(w, "forbidden", http.StatusForbidden)
						return
					}
					fmt.Fprint(w, binary)
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			dir := t.TempDir()
			path := filepath.Join(dir, "tunix")
			if err := os.WriteFile(path, []byte("old"), 0750); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, 0750); err != nil {
				t.Fatal(err)
			}
			current := "dev"
			if scenario == "already current" {
				current = tag
			}
			gotTag, changed, err := installLatest(context.Background(), srv.Client(), srv.URL+"/latest", srv.URL+"/releases/latest", srv.URL, "amd64", current, path)
			if (err != nil) != (scenario == "invalid checksum" || scenario == "asset forbidden") || changed != (scenario == "valid" || scenario == "api forbidden") {
				t.Fatalf("result: %q %v %v", gotTag, changed, err)
			}
			if scenario == "asset forbidden" && (err == nil || !strings.Contains(err.Error(), "fetch Linux binary") || !strings.Contains(err.Error(), "HTTP 403")) {
				t.Fatalf("unexpected diagnostic: %v", err)
			}
			if err == nil && gotTag != tag {
				t.Fatalf("version %q", gotTag)
			}
			if scenario == "already current" && requests != 0 {
				t.Fatalf("downloaded unchanged release")
			}
			bytes, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			want := "old"
			if changed {
				want = binary
			}
			if string(bytes) != want {
				t.Fatalf("binary after update: %q", bytes)
			}
			fi, err := os.Stat(path)
			if err != nil || fi.Mode().Perm() != 0750 {
				t.Fatalf("permissions after update: %v %v", fi, err)
			}
			entries, err := os.ReadDir(dir)
			if err != nil || len(entries) != 1 {
				t.Fatalf("stray temporary files: %v %v", entries, err)
			}
		})
	}
}

func TestWebDiscoveryRejectsRedirectOutsideReleasePage(t *testing.T) {
	for _, location := range []string{"https://example.test/releases/tag/v1.0.1", "/somewhere-else/tag/v1.0.1", "/releases/tag/not-a-release"} {
		t.Run(location, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, location, http.StatusFound)
			}))
			defer srv.Close()
			if _, err := webReleaseTag(t.Context(), srv.Client(), srv.URL+"/releases/latest"); err == nil {
				t.Fatal("accepted unexpected redirect")
			}
		})
	}
}
