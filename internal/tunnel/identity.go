package tunnel

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type Join struct {
	Name      string `json:"name,omitempty"`
	V         int    `json:"v"`
	Endpoint  string `json:"endpoint"`
	Transport string `json:"transport"`
	Carrier   string `json:"carrier"`
	Path      string `json:"path,omitempty"`
	Pin       []byte `json:"pin,omitempty"`
	Key       []byte `json:"key"`
}

func (j Join) link() string {
	b, _ := json.Marshal(j)
	return "tunix://" + base64.RawURLEncoding.EncodeToString(b)
}

func decodeJoin(link string) (Join, error) {
	var j Join
	raw, ok := strings.CutPrefix(link, "tunix://")
	invalid := errors.New("invalid or unsupported join link")
	if !ok || len(raw) > 4096 {
		return j, invalid
	}
	b, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return j, invalid
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&j) != nil || d.Decode(new(any)) != io.EOF || j.V != 1 || len(j.Key) != 32 ||
		(len(j.Pin) != 0 && len(j.Pin) != 32) || endpoint(j.Endpoint, false) != nil ||
		(j.Transport != "tcp" && j.Transport != "tcpmux") {
		return Join{}, invalid
	}
	if (j.Carrier != "tls" && j.Carrier != "wss") || (j.Carrier == "tls" && j.Path != "") || (j.Carrier == "wss" && !validPath(j.Path)) {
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

// Publish complete state files atomically and never replace an existing identity.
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

func generateIdentity() ([]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	cert := x509.Certificate{SerialNumber: new(big.Int).SetBytes(randomBytes(16)), Subject: pkix.Name{CommonName: "tunix"}, NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(1, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, &cert, &cert, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	priv, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv})...), nil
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

func pinnedCertificate(dir string) (tls.Certificate, error) {
	if err := privateDirectory(dir); err != nil {
		return tls.Certificate{}, err
	}
	b, err := persistent(dir, "identity.pem", generateIdentity)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.X509KeyPair(b, b)
}

// GenerateTLS creates the pinned PEM identity if missing and returns its fingerprint.
func GenerateTLS(dir string) (string, error) {
	cert, err := pinnedCertificate(dir)
	if err != nil {
		return "", err
	}
	now := time.Now()
	if now.Before(cert.Leaf.NotBefore) || now.After(cert.Leaf.NotAfter) {
		return "", errors.New("existing certificate is outside its validity period")
	}
	return fmt.Sprintf("%x", sha256.Sum256(cert.Certificate[0])), nil
}

// RotateTLS replaces the pinned certificate and private key together.
func RotateTLS(dir string) (string, error) {
	if err := privateDirectory(dir); err != nil {
		return "", err
	}
	data, err := generateIdentity()
	if err != nil {
		return "", err
	}
	pair, err := tls.X509KeyPair(data, data)
	if err != nil {
		return "", err
	}
	if err := writePrivateFile(dir, filepath.Join(dir, "identity.pem"), data, true); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(pair.Certificate[0])), nil
}

func identity(c Settings) (Join, *tls.Config, error) {
	j := Join{V: 1, Name: c.Name, Endpoint: c.Advertise, Transport: c.Transport, Carrier: c.Carrier.Type, Path: c.Carrier.Path}
	if err := privateDirectory(c.StateDir); err != nil {
		return j, nil, err
	}
	var err error
	j.Key, err = persistent(c.StateDir, "join.key", func() ([]byte, error) { return randomBytes(32), nil })
	if err != nil {
		return j, nil, err
	}
	if len(j.Key) != 32 {
		return j, nil, errors.New("invalid persisted join credential")
	}
	var pair tls.Certificate
	if c.Carrier.Certificate == "auto" {
		dir := c.CertDir
		if dir == "" {
			dir = c.StateDir
		}
		pair, err = pinnedCertificate(dir)
	} else {
		pair, err = tls.LoadX509KeyPair(c.Carrier.CertFile, c.Carrier.KeyFile)
	}
	if err != nil {
		return j, nil, err
	}
	now := time.Now()
	if now.Before(pair.Leaf.NotBefore) || now.After(pair.Leaf.NotAfter) {
		return j, nil, errors.New("server certificate is outside its validity period")
	}
	if c.Carrier.Certificate == "auto" {
		pin := sha256.Sum256(pair.Certificate[0])
		j.Pin = pin[:]
	}
	return j, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}}, nil
}

func (j Join) tlsConfig() *tls.Config {
	host, _, _ := net.SplitHostPort(j.Endpoint)
	c := &tls.Config{MinVersion: tls.VersionTLS13, ServerName: host}
	if len(j.Pin) != 0 {
		c.InsecureSkipVerify = true // Exact leaf pin and validity are verified below.
		c.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("missing peer certificate")
			}
			cert := cs.PeerCertificates[0]
			pin := sha256.Sum256(cert.Raw)
			if subtle.ConstantTimeCompare(pin[:], j.Pin) != 1 {
				return errors.New("certificate pin mismatch")
			}
			if now := time.Now(); now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
				return errors.New("certificate is outside its validity period")
			}
			return nil
		}
	}
	return c
}
