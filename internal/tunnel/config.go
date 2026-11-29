package tunnel

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"

	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type Settings struct {
	IPv4Subnet string `yaml:"ipv4_subnet"`
	Name       string `yaml:"-"`
	Listen     string `yaml:"listen"`
	Advertise  string `yaml:"advertise"`
	Transport  string `yaml:"transport"`
	Carrier    struct {
		Type        string `yaml:"type"`
		Path        string `yaml:"path"`
		Certificate string `yaml:"certificate"`
		CertFile    string `yaml:"cert_file"`
		KeyFile     string `yaml:"key_file"`
	} `yaml:"carrier"`
	Forwarders    []string      `yaml:"forwarders"`
	Handshake     time.Duration `yaml:"handshake_timeout"`
	Pair          time.Duration `yaml:"pair_timeout"`
	Dial          time.Duration `yaml:"dial_timeout"`
	Write         time.Duration `yaml:"write_timeout"`
	Keepalive     time.Duration `yaml:"keepalive"`
	UDPIdle       time.Duration `yaml:"udp_idle"`
	HalfCloseIdle time.Duration `yaml:"tcp_half_close_idle"`
	MaxFlows      int           `yaml:"max_flows"`
	MaxUDP        int           `yaml:"max_udp_associations"`
	CertDir       string        `yaml:"-"`
	Rules         []Rule        `yaml:"-"`
}

type Rule struct {
	Network     string
	Port        string
	Target      string
	Transparent bool `json:"Transparent,omitempty"`
	Proxy       bool
	BindIP      string `json:"BindIP,omitempty"`
	UDPID       uint16 `json:"UDPID,omitempty"`
}

func loadConfig(path string) (Settings, error) {
	var c Settings
	f, err := os.Open(path)
	if err != nil {
		return c, err
	}
	defer f.Close()
	return parseConfig(f)
}

func parseConfig(r io.Reader) (Settings, error) {
	c := Settings{Handshake: 10 * time.Second, Pair: 10 * time.Second, Dial: 5 * time.Second, Write: 15 * time.Second, Keepalive: 10 * time.Second, UDPIdle: 180 * time.Second, HalfCloseIdle: 5 * time.Minute, MaxFlows: 4096, MaxUDP: 1024}
	c.Carrier.Certificate = "auto"
	d := yaml.NewDecoder(r)
	d.KnownFields(true)
	if err := d.Decode(&c); err != nil {
		return c, err
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		return c, errors.New("expected one YAML document")
	}
	if c.Carrier.Type == "wss" {
		c.Carrier.Type, c.Carrier.Path = "tls", ""
	}
	err := c.validate()
	return c, err
}

var portPattern = regexp.MustCompile(`^[0-9]+$`)
var dottedNumeric = regexp.MustCompile(`^[0-9.]+$`)
var hostnameLabel = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
var pathPattern = regexp.MustCompile(`^/[a-zA-Z0-9._~/-]*$`)

func port(s string) (string, error) {
	n, err := strconv.ParseUint(s, 10, 16)
	if err != nil || n == 0 || !portPattern.MatchString(s) {
		return "", fmt.Errorf("invalid port %q", s)
	}
	return strconv.FormatUint(n, 10), nil
}

func endpoint(s string, wildcard bool) error {
	host, p, err := net.SplitHostPort(s)
	if err != nil {
		return err
	}
	if _, err = port(p); err != nil {
		return err
	}
	if host == "" && wildcard {
		return nil
	}
	if ip, e := netip.ParseAddr(host); e == nil {
		if ip.Unmap().IsUnspecified() && !wildcard {
			return errors.New("wildcard address is not reachable")
		}
		if ip.Zone() != "" && !wildcard {
			return errors.New("scoped address is not supported")
		}
		return nil
	}
	if strings.HasPrefix(s, "[") || (strings.Contains(host, ".") && dottedNumeric.MatchString(host)) {
		return fmt.Errorf("invalid IP address %q", host)
	}
	if len(host) > 253 {
		return errors.New("hostname too long")
	}
	for _, label := range strings.Split(strings.TrimSuffix(host, "."), ".") {
		if !hostnameLabel.MatchString(label) {
			return fmt.Errorf("invalid hostname %q", host)
		}
	}
	return nil
}

func parseRule(s string) (Rule, error) {
	var r Rule
	network, body, ok := strings.Cut(s, "://")
	if !ok {
		network, body = "tcp", s
	}
	if network != "tcp" && network != "udp" {
		return r, errors.New("expected tcp:// or udp://")
	}
	r.Network = network
	mapping, query, hasQuery := strings.Cut(body, "?")
	if hasQuery && network == "udp" && query == "transparent=1" {
		r.Transparent = true
	} else if hasQuery {
		if network != "tcp" {
			return r, errors.New("pp is supported only on TCP")
		}
		if query != "pp=0" && query != "pp=1" {
			return r, errors.New("expected a single pp=0 or pp=1")
		}
		r.Proxy = query == "pp=1"
	}
	public, target, hasTarget := strings.Cut(mapping, "=")
	var err error
	r.BindIP, r.Port, err = mappingAddress(public)
	if err != nil {
		return r, fmt.Errorf("listener: %w", err)
	}
	ip, err := netip.ParseAddr(r.BindIP)
	if err != nil {
		return r, errors.New("listener address must be an IP")
	}
	r.BindIP = ip.Unmap().String()
	if !hasTarget {
		target = r.Port
	}
	host, p, err := mappingAddress(target)
	if err != nil {
		return r, fmt.Errorf("destination: %w", err)
	}
	r.Target = net.JoinHostPort(host, p)
	if err := endpoint(r.Target, true); err != nil {
		return r, fmt.Errorf("destination: %w", err)
	}
	if r.Transparent {
		target, err := netip.ParseAddrPort(r.Target)
		if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || !target.Addr().Is4() || !target.Addr().IsGlobalUnicast() {
			return r, errors.New("transparent UDP requires explicit unicast IPv4 addresses on both sides")
		}
	}
	return r, nil
}

func mappingAddress(value string) (string, string, error) {
	if p, err := port(value); err == nil {
		return "0.0.0.0", p, nil
	}
	host, raw, err := net.SplitHostPort(value)
	if err != nil {
		return "", "", err
	}
	p, err := port(raw)
	if host == "" {
		host = "0.0.0.0"
	}
	return host, p, err
}

func listenNetwork(network, host string) string {
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return network
	}
	if ip.Unmap().Is4() {
		return network + "4"
	}
	return network + "6"
}

func addressesOverlap(a, b string) bool {
	if a == b || a == "" || b == "" {
		return true
	}
	x, xe := netip.ParseAddr(a)
	y, ye := netip.ParseAddr(b)
	if xe != nil || ye != nil {
		return strings.EqualFold(a, b)
	}
	x, y = x.Unmap(), y.Unmap()
	return x == y || x.Is4() == y.Is4() && (x.IsUnspecified() || y.IsUnspecified())
}

func (r Rule) udpID() uint16 {
	if r.UDPID != 0 {
		return r.UDPID
	}
	n, _ := strconv.ParseUint(r.Port, 10, 16)
	return uint16(n)
}

func (c *Settings) validate() error {
	if c.IPv4Subnet != "" {
		if _, _, err := privatePair(c.IPv4Subnet); err != nil {
			return err
		}
	}
	if err := endpoint(c.Listen, true); err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	if c.Advertise == "" {
		host, p, _ := net.SplitHostPort(c.Listen)
		if ip, err := netip.ParseAddr(host); err == nil && ip.Unmap().IsUnspecified() {
			if ip.Unmap().Is4() {
				host = "127.0.0.1"
			} else {
				host = "::1"
			}
		}
		if host == "" {
			host = "127.0.0.1"
		}
		c.Advertise = net.JoinHostPort(host, p)
	}
	if err := endpoint(c.Advertise, false); err != nil {
		return fmt.Errorf("advertise: %w", err)
	}
	if c.Transport != "tcp" && c.Transport != "tcpmux" {
		return errors.New("transport must be tcp or tcpmux")
	}
	switch c.Carrier.Type {
	case "tls":
		if c.Carrier.Path != "" {
			return errors.New("carrier.path is unsupported for direct TLS")
		}
	default:
		return errors.New("carrier.type must be tls")
	}
	switch c.Carrier.Certificate {
	case "auto":
		if c.Carrier.CertFile != "" || c.Carrier.KeyFile != "" {
			return errors.New("carrier.certificate auto disallows cert_file and key_file")
		}
	case "public":
		if c.Carrier.CertFile == "" || c.Carrier.KeyFile == "" {
			return errors.New("carrier.certificate public requires cert_file and key_file")
		}
	default:
		return errors.New("carrier.certificate must be auto or public")
	}
	times := []struct {
		name  string
		value time.Duration
	}{
		{"handshake_timeout", c.Handshake}, {"pair_timeout", c.Pair}, {"dial_timeout", c.Dial}, {"write_timeout", c.Write}, {"keepalive", c.Keepalive}, {"udp_idle", c.UDPIdle},
	}
	for _, v := range times {
		if v.value < time.Millisecond || v.value > 24*time.Hour {
			return fmt.Errorf("%s must be between 1ms and 24h", v.name)
		}
	}
	if c.HalfCloseIdle < 0 || c.HalfCloseIdle > 24*time.Hour {
		return errors.New("tcp_half_close_idle must be between 0 and 24h")
	}
	if c.MaxFlows < 1 || c.MaxFlows > 8192 {
		return errors.New("max_flows must be 1–8192")
	}
	if c.MaxUDP < 1 || c.MaxUDP > 8192 {
		return errors.New("max_udp_associations must be 1–8192")
	}
	if len(c.Forwarders) > 256 {
		return errors.New("forwarders must have at most 256 entries")
	}
	c.Rules = nil
	host, p, _ := net.SplitHostPort(c.Listen)
	p, _ = port(p)
	seen := map[string][]string{"tcp:" + p: {host}}
	udpPorts := make(map[uint16]bool)
	for _, s := range c.Forwarders {
		r, err := parseRule(s)
		if err != nil {
			return fmt.Errorf("forwarder %q: %w", s, err)
		}
		key := r.Network + ":" + r.Port
		for _, ip := range seen[key] {
			if addressesOverlap(ip, r.BindIP) {
				return fmt.Errorf("forwarder %q: conflicting listener", s)
			}
		}
		seen[key] = append(seen[key], r.BindIP)
		if r.Network == "udp" {
			udpPorts[r.udpID()] = true
		}
		c.Rules = append(c.Rules, r)
	}
	assigned := make(map[uint16]bool)
	var next uint16 = 1
	for i := range c.Rules {
		r := &c.Rules[i]
		if r.Network != "udp" {
			continue
		}
		id := r.udpID()
		if assigned[id] {
			for udpPorts[next] || assigned[next] {
				next++
			}
			r.UDPID = next
			id = next
		}
		assigned[id] = true
	}

	return nil
}
