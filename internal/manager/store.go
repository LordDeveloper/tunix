package manager

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/LordDeveloper/tunix/internal/tunnel"
	"golang.org/x/sys/unix"
)

const DefaultRoot = "/etc/tunix"

type Store struct{ Root, UnitDir string }

type Tunnel struct {
	Name         string
	Directory    string
	Config       string
	ClientConfig string
	UnitDir      string
}

var namePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$`)

func (s Store) paths(name string) (Tunnel, error) {
	if !namePattern.MatchString(name) {
		return Tunnel{}, errors.New("tunnel name must contain 1–63 ASCII letters, digits, underscores or hyphens and start with a letter or digit")
	}
	dir := filepath.Join(s.Root, "tunnels", name)
	units := s.UnitDir
	if units == "" {
		units = "/etc/systemd/system"
	}
	return Tunnel{UnitDir: units, Name: name, Directory: dir, Config: filepath.Join(dir, "server.yaml"), ClientConfig: filepath.Join(dir, "client.yaml")}, nil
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
	for _, dir := range []string{filepath.Dir(t.Directory), t.Directory} {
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
	return s.CreateWithOptions(name, transport, "", "")
}

func (s Store) CreateWithOptions(name, transport, requestedPort, advertisedHost string, ipv4Subnet ...string) (Tunnel, error) {
	if transport != "tcp" && transport != "tcpmux" && transport != "gre" {
		return Tunnel{}, errors.New("transport must be tcp, tcpmux or gre")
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
	if requestedPort != "" {
		n, err := strconv.ParseUint(requestedPort, 10, 16)
		if err != nil || n == 0 {
			return t, errors.New("tunnel port must be between 1 and 65535")
		}
		listen = strconv.FormatUint(n, 10)
		if reserved[listen] {
			return t, fmt.Errorf("TCP port %s is already used by a managed tunnel", listen)
		}
	}
	if listen == "" {
		return t, errors.New("no free default TCP carrier port in managed configurations")
	}

	stage, err := os.MkdirTemp(root, ".new-")
	if err != nil {
		return t, err
	}
	defer os.RemoveAll(stage)
	for _, sub := range []string{"certificates"} {
		if err := os.Mkdir(filepath.Join(stage, sub), 0700); err != nil {
			return t, err
		}
	}
	advertise := ""
	bindHost := "0.0.0.0"
	if advertisedHost != "" {
		host := strings.TrimPrefix(strings.TrimSuffix(advertisedHost, "]"), "[")
		if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
			bindHost = "::"
		}
		advertise = fmt.Sprintf("advertise: %q\n", net.JoinHostPort(host, listen))
	}
	config := fmt.Sprintf(`# Use tunix link NAME HOST:PORT to share a reachable address.
listen: %q
%stransport: %s
forwarders: []
`, net.JoinHostPort(bindHost, listen), advertise, transport)
	if len(ipv4Subnet) > 0 && ipv4Subnet[0] != "" {
		config += fmt.Sprintf("ipv4_subnet: %q\n", ipv4Subnet[0])
	}
	if transport == "gre" {
		var local, peer string
		switch len(ipv4Subnet) {
		case 2:
			peer = ipv4Subnet[1]
			var err error
			local, err = tunnel.GRESourceIPv4(peer)
			if err != nil {
				return t, err
			}
		case 3:
			local, peer = ipv4Subnet[1], ipv4Subnet[2]
		default:
			return t, errors.New("GRE requires a private subnet and a reachable peer IPv4")
		}
		config += fmt.Sprintf("gre_local: %q\ngre_peer: %q\n", local, peer)
	}
	if err := os.WriteFile(filepath.Join(stage, "server.yaml"), []byte(config), 0600); err != nil {
		return t, err
	}
	if _, err := tunnel.TCPPorts(filepath.Join(stage, "server.yaml")); err != nil {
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
	return tunnel.Layout{Name: t.Name, KeyDirectory: t.Directory}
}

func (t Tunnel) JoinLink(override string) (string, error) {
	return tunnel.JoinLink(t.Config, t.Layout(), override)
}
