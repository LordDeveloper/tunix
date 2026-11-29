package release

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

const releaseAPI = "https://api.github.com/repos/LordDeveloper/tunix/releases/latest"
const releasePage = "https://github.com/LordDeveloper/tunix/releases/latest"
const releaseDownloads = "https://github.com/LordDeveloper/tunix/releases/download"
const maxBinary = 64 << 20

var releaseTag = regexp.MustCompile(`^(build-[a-f0-9]{40}|v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*))$`)

func Update(ctx context.Context, stdout io.Writer, version string) error {
	if runtime.GOOS != "linux" || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		return errors.New("self-update supports Linux amd64 and arm64")
	}
	path, err := os.Executable()
	if err != nil {
		return err
	}
	path, err = filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	client := &http.Client{
		Timeout: 2 * time.Minute,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Scheme != "https" || len(via) >= 10 {
				return errors.New("unsafe release download redirect")
			}
			return nil
		},
	}
	tag, changed, err := installLatest(ctx, client, releaseAPI, releasePage, releaseDownloads, runtime.GOARCH, version, path)
	if err != nil {
		return err
	}
	if changed {
		_, err = fmt.Fprintf(stdout, "Updated to %s. Restart running tunix processes to use it.\n", tag)
	} else {
		_, err = fmt.Fprintf(stdout, "Already up to date (%s).\n", tag)
	}
	return err
}

func download(ctx context.Context, client *http.Client, url string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		res.Body.Close()
		return nil, fmt.Errorf("%s returned HTTP %d", res.Request.URL.Hostname(), res.StatusCode)
	}
	return res.Body, nil
}

func discoverRelease(ctx context.Context, client *http.Client, api, page string) (string, error) {
	apiCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	tag, apiErr := apiReleaseTag(apiCtx, client, api)
	cancel()
	if apiErr == nil {
		return tag, nil
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	tag, webErr := webReleaseTag(ctx, client, page)
	if webErr == nil {
		return tag, nil
	}
	return "", fmt.Errorf("check latest release: API: %v, release page: %w", apiErr, webErr)
}

func apiReleaseTag(ctx context.Context, client *http.Client, api string) (string, error) {
	metadata, err := download(ctx, client, api)
	if err != nil {
		return "", err
	}
	defer metadata.Close()
	var release struct {
		Tag string `json:"tag_name"`
	}
	if err := json.NewDecoder(io.LimitReader(metadata, 256<<10)).Decode(&release); err != nil || !releaseTag.MatchString(release.Tag) {
		return "", errors.New("invalid latest release metadata")
	}
	return release.Tag, nil
}

func webReleaseTag(ctx context.Context, client *http.Client, page string) (string, error) {
	// GitHub's public latest-release route redirects to /releases/tag/<version>.
	// Read the Location without following it or downloading the HTML.
	web := *client
	web.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, page, nil)
	if err != nil {
		return "", err
	}
	res, err := web.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
	default:
		return "", fmt.Errorf("%s returned HTTP %d", req.URL.Hostname(), res.StatusCode)
	}
	location, err := res.Location()
	if err != nil {
		return "", err
	}
	if !sameReleaseOrigin(req.URL, location) {
		return "", errors.New("unexpected latest release redirect origin")
	}
	tag, ok := strings.CutPrefix(location.Path, strings.TrimSuffix(req.URL.Path, "/latest")+"/tag/")
	if !ok || !releaseTag.MatchString(tag) {
		return "", errors.New("invalid tag in latest release redirect")
	}
	return tag, nil
}

func sameReleaseOrigin(source, destination *url.URL) bool {
	return source.Scheme == destination.Scheme && source.Host == destination.Host && destination.User == nil
}

func installLatest(ctx context.Context, client *http.Client, api, page, base, arch, current, path string) (string, bool, error) {
	tag, err := discoverRelease(ctx, client, api, page)
	if err != nil {
		return "", false, err
	}
	if tag == current {
		return tag, false, nil
	}
	asset := "tunix-linux-" + arch
	url := base + "/" + tag + "/"
	manifest, err := download(ctx, client, url+"SHA256SUMS")
	if err != nil {
		return "", false, fmt.Errorf("fetch release checksums: %w", err)
	}
	expected, err := releaseChecksum(manifest, asset)
	manifest.Close()
	if err != nil {
		return "", false, err
	}
	original, err := os.Lstat(path)
	if err != nil {
		return "", false, err
	}
	if !original.Mode().IsRegular() {
		return "", false, errors.New("installed executable is not a regular file")
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tunix-update-")
	if err != nil {
		return "", false, fmt.Errorf("stage update next to executable: %w", err)
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	binary, err := download(ctx, client, url+asset)
	if err != nil {
		return "", false, fmt.Errorf("fetch Linux binary: %w", err)
	}
	sha := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, sha), io.LimitReader(binary, maxBinary+1))
	binary.Close()
	if err != nil {
		return "", false, fmt.Errorf("save Linux binary: %w", err)
	}
	if n <= 0 || n > maxBinary || hex.EncodeToString(sha.Sum(nil)) != expected {
		return "", false, errors.New("release binary failed size or SHA-256 verification")
	}
	if err := tmp.Chmod(original.Mode().Perm()); err != nil {
		return "", false, err
	}
	if err := tmp.Sync(); err != nil {
		return "", false, err
	}
	if err := tmp.Close(); err != nil {
		return "", false, err
	}
	if err := ctx.Err(); err != nil {
		return "", false, err
	}
	live, err := os.Lstat(path)
	if err != nil {
		return "", false, err
	}
	if !os.SameFile(original, live) {
		return "", false, errors.New("installed executable changed during update")
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return "", false, fmt.Errorf("replace installed executable: %w", err)
	}
	return tag, true, nil
}

func releaseChecksum(r io.Reader, asset string) (string, error) {
	s := bufio.NewScanner(io.LimitReader(r, 8193))
	s.Buffer(make([]byte, 1024), 8192)
	var checksum string
	var bytesRead int
	for s.Scan() {
		bytesRead += len(s.Bytes()) + 1
		fields := strings.Fields(s.Text())
		if len(fields) != 2 || fields[1] != asset {
			continue
		}
		decoded, err := hex.DecodeString(fields[0])
		if err != nil || len(decoded) != sha256.Size || checksum != "" {
			return "", errors.New("invalid release checksum")
		}
		checksum = hex.EncodeToString(decoded)
	}
	if s.Err() != nil || checksum == "" || bytesRead > 8192 {
		return "", errors.New("missing or invalid release checksum manifest")
	}
	return checksum, nil
}
