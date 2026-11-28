package manager

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/LordDeveloper/tunix/internal/tunnel"
	"golang.org/x/sys/unix"
)

const DefaultRoot = "/etc/tunix"

type Store struct{ Root string }

type Tunnel struct {
	Name         string
	Directory    string
	Config       string
	ClientConfig string
	State        string
	Certificates string
	Runtime      string
	LinkFile     string
}

var namePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$`)

func (s Store) paths(name string) (Tunnel, error) {
	if !namePattern.MatchString(name) {
		return Tunnel{}, errors.New("tunnel name must contain 1–63 ASCII letters, digits, underscores or hyphens and start with a letter or digit")
	}
	dir := filepath.Join(s.Root, "tunnels", name)
	return Tunnel{Name: name, Directory: dir, Config: filepath.Join(dir, "server.yaml"), ClientConfig: filepath.Join(dir, "client.yaml"), State: filepath.Join(dir, "state"),
		Certificates: filepath.Join(dir, "certificates"), Runtime: filepath.Join(dir, "runtime"), LinkFile: filepath.Join(dir, "runtime", "join.link")}, nil
}

func checkDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("%s must be a private directory", path)
	}
	return nil
}

func (s Store) List() ([]string, error) {
	root := filepath.Join(s.Root, "tunnels")
	if err := checkDirectory(root); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	dirs, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, d := range dirs {
		if d.IsDir() && namePattern.MatchString(d.Name()) {
			names = append(names, d.Name())
		}
	}
	return names, nil
}

func (s Store) Open(name string) (Tunnel, error) {
	t, err := s.paths(name)
	if err != nil {
		return t, err
	}
	for _, dir := range []string{filepath.Dir(t.Directory), t.Directory, t.State, t.Certificates, t.Runtime} {
		if err := checkDirectory(dir); err != nil {
			return t, fmt.Errorf("open tunnel %s: %w", name, err)
		}
	}
	return t, nil
}

func (t Tunnel) Has(role string) bool {
	path := t.Config
	if role == "client" {
		path = t.ClientConfig
	}
	fi, err := os.Lstat(path)
	mask := os.FileMode(0022)
	if role == "client" {
		mask = 0077
	}
	return err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&mask == 0
}

func (s Store) Create(name, transport string) (Tunnel, error) {
	if transport != "tcp" && transport != "tcpmux" {
		return Tunnel{}, errors.New("transport must be tcp or tcpmux")
	}
	t, err := s.paths(name)
	if err != nil {
		return t, err
	}
	root := filepath.Dir(t.Directory)
	if err := os.MkdirAll(root, 0700); err != nil {
		return t, err
	}
	if err := checkDirectory(root); err != nil {
		return t, err
	}
	lock, err := os.Open(root)
	if err != nil {
		return t, err
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX); err != nil {
		return t, err
	}
	if _, err := os.Lstat(t.Directory); err == nil {
		return t, fmt.Errorf("tunnel %s already exists", name)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return t, err
	}
	names, err := s.List()
	if err != nil {
		return t, err
	}
	reserved := make(map[string]bool)
	for _, existing := range names {
		layout, _ := s.paths(existing)
		ports, err := tunnel.TCPPorts(layout.Config)
		if err != nil {
			continue
		} // Allow new tunnels even while another configuration is being edited.
		for _, port := range ports {
			reserved[port] = true
		}
	}
	listen := availablePort(reserved, 8443, 14999)
	forward := availablePort(reserved, 15400, 65535)
	if listen == "" || forward == "" {
		return t, errors.New("no free default TCP ports in managed configurations")
	}
	stage, err := os.MkdirTemp(root, ".new-")
	if err != nil {
		return t, err
	}
	defer os.RemoveAll(stage)
	for _, sub := range []string{"certificates", "state", "runtime"} {
		if err := os.Mkdir(filepath.Join(stage, sub), 0700); err != nil {
			return t, err
		}
	}
	config := fmt.Sprintf(`# Replace the advertised loopback endpoint before allowing remote clients.
listen: "0.0.0.0:%s"
advertise: "127.0.0.1:%s"
transport: %s
carrier:
  type: wss
  path: "/tunix"
  certificate: auto
forwarders:
  - "tcp://%s=15041"
`, listen, listen, transport, forward)
	if err := os.WriteFile(filepath.Join(stage, "server.yaml"), []byte(config), 0600); err != nil {
		return t, err
	}
	if _, err := tunnel.GenerateTLS(filepath.Join(stage, "certificates")); err != nil {
		return t, err
	}
	if err := os.Rename(stage, t.Directory); err != nil {
		return t, err
	}
	return t, nil
}

func availablePort(reserved map[string]bool, first, last int) string {
	for n := first; n <= last; n++ {
		p := strconv.Itoa(n)
		if !reserved[p] {
			return p
		}
	}
	return ""
}

func (t Tunnel) Layout() tunnel.Layout {
	return tunnel.Layout{Name: t.Name, State: t.State, Certificates: t.Certificates}
}

func (t Tunnel) JoinLink() (string, error) {
	fi, err := os.Lstat(t.LinkFile)
	if err != nil {
		return "", fmt.Errorf("join link unavailable: %w", err)
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0077 != 0 || fi.Size() > 4097 {
		return "", errors.New("join link file must be private and contain a single link")
	}
	b, err := os.ReadFile(t.LinkFile)
	if err != nil {
		return "", err
	}
	link := strings.TrimSpace(string(b))
	if !strings.HasPrefix(link, "tunix://") || strings.ContainsAny(link, " \t\r\n") {
		return "", errors.New("join link unavailable, check the tunnel service status")
	}
	return link, nil
}
