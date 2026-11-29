package tunnel

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

type Join struct {
	V          int    `json:"v"`
	Name       string `json:"name,omitempty"`
	Endpoint   string `json:"endpoint,omitempty"`
	Transport  string `json:"transport,omitempty"`
	Carrier    string `json:"carrier,omitempty"`
	GRELocal   string `json:"gre_local,omitempty"`
	GREPeer    string `json:"gre_peer,omitempty"`
	IPv4Subnet string `json:"ipv4_subnet,omitempty"`
	Key        []byte `json:"key"`
}

const (
	defaultEndpoint  = "127.0.0.1:8443"
	defaultTransport = "tcp"
	defaultCarrier   = "tcp"
)

func (j Join) link() string {
	if j.V == 3 {
		if j.Endpoint == defaultEndpoint {
			j.Endpoint = ""
		}
		if j.Transport == defaultTransport {
			j.Transport = ""
		}

	}
	b, _ := json.Marshal(j)
	if j.V == 1 {
		return "tunix://" + base64.RawURLEncoding.EncodeToString(b)
	}
	return "tunix://" + base64.StdEncoding.EncodeToString(b)
}

func decodeJoin(link string) (Join, error) {
	var j Join
	raw, prefixed := strings.CutPrefix(link, "tunix://")
	invalid := errors.New("invalid or unsupported join link")
	if len(raw) > 4096 {
		return j, invalid
	}
	b, err := base64.StdEncoding.DecodeString(raw)
	if err != nil && prefixed {
		b, err = base64.RawURLEncoding.DecodeString(raw)
	}
	if err != nil {
		return j, invalid
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&j) != nil || d.Decode(new(any)) != io.EOF || j.V != 3 {
		return Join{}, invalid
	}
	if j.V == 3 {
		if j.Endpoint == "" {
			j.Endpoint = defaultEndpoint
		}
		if j.Transport == "" {
			j.Transport = defaultTransport
		}
		if j.Carrier == "" {

			j.Carrier = defaultCarrier
		}
	}
	if j.Transport == "gre" {
		if _, _, err := privatePair(j.IPv4Subnet); err != nil || !greAddress(j.GRELocal) || !greAddress(j.GREPeer) || j.GRELocal == j.GREPeer {
			return Join{}, invalid
		}
		return j, nil
	}

	if len(j.Key) != 32 || endpoint(j.Endpoint, false) != nil ||
		(j.Transport != "tcp" && j.Transport != "tcpmux") ||
		j.Carrier != defaultCarrier {
		return Join{}, invalid
	}
	return j, nil
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

func randomID() string { return base64.RawURLEncoding.EncodeToString(randomBytes(16)) }

// Publish complete identity files atomically and never replace an existing identity.
func persistent(dir, name string, generate func() ([]byte, error)) ([]byte, error) {
	path := filepath.Join(dir, name)
	read := func() ([]byte, error) {
		st, err := os.Lstat(path)
		if err != nil {
			return nil, err
		}
		if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
			return nil, fmt.Errorf("%s must be a private regular file", name)
		}
		return os.ReadFile(path)
	}
	b, err := read()
	if !errors.Is(err, os.ErrNotExist) {
		return b, err
	}
	b, err = generate()
	if err != nil {
		return nil, err
	}
	if err = writePrivateFile(dir, path, b, false); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	return read()
}

func writePrivateFile(dir, path string, b []byte, replace bool) error {
	tmp, err := os.CreateTemp(dir, ".tunix-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(b)
	if err == nil {
		err = tmp.Sync()
	}
	closeErr := tmp.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if replace {
		return os.Rename(tmp.Name(), path)
	}
	return os.Link(tmp.Name(), path)
}

func privateDirectory(dir string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	st, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("%s must be a private directory (0700)", dir)
	}
	return nil
}

func identity(c Settings) (Join, struct{}, error) {
	j := Join{V: 3, Name: c.Name, Endpoint: c.Advertise, Transport: c.Transport, Carrier: defaultCarrier}
	if c.Transport == "gre" {
		j.GRELocal, j.GREPeer, j.IPv4Subnet = c.GREPeer, c.GRELocal, c.IPv4Subnet
		return j, struct{}{}, nil
	}
	if err := privateDirectory(c.CertDir); err != nil {
		return j, struct{}{}, err
	}
	key, err := persistent(c.CertDir, "join.key", func() ([]byte, error) { return randomBytes(32), nil })
	if err == nil && len(key) != 32 {
		err = errors.New("invalid join key")
	}
	j.Key = key
	return j, struct{}{}, err
}
