package tunnel

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"

	"gopkg.in/yaml.v3"
)

type cachedClient struct {
	Version    int    `yaml:"version"`
	Name       string `yaml:"name"`
	Endpoint   string `yaml:"endpoint"`
	Transport  string `yaml:"transport"`
	Carrier    string `yaml:"carrier"`
	Path       string `yaml:"path,omitempty"`
	Pin        string `yaml:"certificate_pin_sha256,omitempty"`
	Credential string `yaml:"credential"`
}

func CacheLink(link string) (string, []byte, error) {
	j, err := decodeJoin(link)
	if err != nil || j.Name == "" {
		return j.Name, nil, err
	}
	data, err := yaml.Marshal(cachedClient{
		Version: j.V, Name: j.Name, Endpoint: j.Endpoint, Transport: j.Transport, Carrier: j.Carrier, Path: j.Path,
		Pin: hex.EncodeToString(j.Pin), Credential: base64.RawURLEncoding.EncodeToString(j.Key),
	})
	return j.Name, data, err
}

func ConnectCached(ctx context.Context, name string, data []byte, ready func() error) error {
	var c cachedClient
	invalid := errors.New("invalid client configuration")
	d := yaml.NewDecoder(bytes.NewReader(data))
	d.KnownFields(true)
	if d.Decode(&c) != nil || d.Decode(new(any)) != io.EOF || c.Name != name {
		return invalid
	}
	pin, err := hex.DecodeString(c.Pin)
	if err != nil {
		return invalid
	}
	credential, err := base64.RawURLEncoding.DecodeString(c.Credential)
	if err != nil {
		return invalid
	}
	j := Join{V: c.Version, Name: c.Name, Endpoint: c.Endpoint, Transport: c.Transport, Carrier: c.Carrier, Path: c.Path, Pin: pin, Key: credential}
	if _, err := decodeJoin(j.link()); err != nil {
		return invalid
	}
	return clientLoop(ctx, j, ready)
}
