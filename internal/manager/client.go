package manager

import (
	"bytes"
	"context"
	"errors"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path/filepath"
)

// CacheClient serializes joins for a given name until the caller releases it.
func (s Store) CacheClient(ctx context.Context, name string, data []byte) (Tunnel, func(), error) {
	t, err := s.paths(name)
	if err != nil {
		return t, nil, err
	}
	root := filepath.Dir(t.Directory)
	if err = os.MkdirAll(root, 0700); err != nil {
		return t, nil, err
	}
	if err = checkDirectory(root); err != nil {
		return t, nil, err
	}
	if err = os.Mkdir(t.Directory, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return t, nil, err
	}
	if err = checkDirectory(t.Directory); err != nil {
		return t, nil, err
	}
	lock, err := os.Open(t.Directory)
	if err != nil {
		return t, nil, err
	}
	unlock := func() { lock.Close() }
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_EX); err != nil {
		unlock()
		return t, nil, err
	}
	done := false
	defer func() {
		if !done {
			unlock()
		}
	}()
	for _, p := range []string{t.Certificates} {
		if err = os.Mkdir(p, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return t, nil, err
		}
		if err = checkDirectory(p); err != nil {
			return t, nil, err
		}
	}
	if t.Starting(ctx, "client") {
		return t, nil, io.EOF
	}
	existing, err := t.ReadClient()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return t, nil, err
	}
	if !bytes.Equal(existing, data) {
		if err := atomicFile(t.ClientConfig, data); err != nil {
			return t, nil, err
		}
	}

	done = true
	return t, unlock, nil
}

func (t Tunnel) ReadClient() ([]byte, error) {
	if !t.Has("client") {
		if _, err := os.Lstat(t.ClientConfig); err != nil {
			return nil, err
		}
		return nil, errors.New("client.yaml must be a private regular file")
	}
	f, err := os.Open(t.ClientConfig)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 8193))
	if err == nil && len(data) > 8192 {
		return nil, errors.New("client config is too large")
	}
	return data, err
}

func atomicFile(path string, data []byte) error { return atomicFileMode(path, data, 0600) }
func atomicFileMode(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".new-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	_, err = f.Write(data)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}
