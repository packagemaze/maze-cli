package hexrepo

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	// PublicKeyFile is the cached RSA public key PEM stored per Feed.
	PublicKeyFile = "public_key.pem"
	// PublicKeyCacheTTL is the maximum age of a cached Feed public key before
	// maze fetches it again from the Feed.
	PublicKeyCacheTTL = 24 * time.Hour
)

// FeedCacheKey returns the per-Feed cache directory name derived from the
// canonical Feed URL.
func FeedCacheKey(feedURL *url.URL) string {
	if feedURL == nil {
		return ""
	}
	normalized := *feedURL
	normalized.Scheme = strings.ToLower(normalized.Scheme)
	normalized.Host = strings.ToLower(normalized.Host)
	normalized.Path = strings.TrimRight(normalized.Path, "/")
	normalized.RawPath = ""
	sum := sha256.Sum256([]byte(normalized.String()))
	return hex.EncodeToString(sum[:])
}

// Cache manages the persistent per-Feed cache directories for Hex, Rebar3, and
// the Feed's cached RSA public key.
type Cache struct {
	// BaseDir returns the user cache root (defaults to os.UserCacheDir).
	BaseDir func() (string, error)
	// Now returns the current time (defaults to time.Now).
	Now func() time.Time
	// PublicKeyTTL is how long a cached public key is trusted (defaults to 24h).
	PublicKeyTTL time.Duration
}

// FeedDir returns the persistent cache directory for feedURL:
// <UserCacheDir>/packagemaze/hex/<feed-hash>.
func (c *Cache) FeedDir(feedURL *url.URL) (string, error) {
	key := FeedCacheKey(feedURL)
	if key == "" {
		return "", errors.New("hex cache requires a Feed URL")
	}
	base, err := c.baseDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "packagemaze", "hex", key), nil
}

// HexHomeDir returns the persistent per-Feed HEX_HOME directory. Hex does not
// provide a separate cache-directory variable independent of HEX_HOME without
// altering XDG variables shared with Mix and other tools, so HEX_HOME holds
// both the persistent package/registry cache and the secret-free hex.config.
func (c *Cache) HexHomeDir(feedURL *url.URL) (string, error) {
	feedDir, err := c.FeedDir(feedURL)
	if err != nil {
		return "", err
	}
	return filepath.Join(feedDir, "hex"), nil
}

// RebarCacheDir returns the persistent per-Feed REBAR_CACHE_DIR directory.
func (c *Cache) RebarCacheDir(feedURL *url.URL) (string, error) {
	feedDir, err := c.FeedDir(feedURL)
	if err != nil {
		return "", err
	}
	return filepath.Join(feedDir, "rebar3"), nil
}

// PublicKeyPath returns the path to the per-Feed cached RSA public key file.
func (c *Cache) PublicKeyPath(feedURL *url.URL) (string, error) {
	feedDir, err := c.FeedDir(feedURL)
	if err != nil {
		return "", err
	}
	return filepath.Join(feedDir, PublicKeyFile), nil
}

// EnsureHexHome prepares the persistent per-Feed HEX_HOME directory and writes
// hex.config atomically via temp-file and rename.
func (c *Cache) EnsureHexHome(feedURL *url.URL, config string) (string, error) {
	dir, err := c.HexHomeDir(feedURL)
	if err != nil {
		return "", err
	}
	if err := ensurePrivateDir(dir); err != nil {
		return "", err
	}
	configPath := filepath.Join(dir, HexConfigFile)
	if err := writeAtomicFileIfChanged(configPath, []byte(config), 0o600); err != nil {
		return "", err
	}
	return dir, nil
}

// EnsureRebarCacheDir prepares the persistent per-Feed REBAR_CACHE_DIR directory.
func (c *Cache) EnsureRebarCacheDir(feedURL *url.URL) (string, error) {
	dir, err := c.RebarCacheDir(feedURL)
	if err != nil {
		return "", err
	}
	if err := ensurePrivateDir(dir); err != nil {
		return "", err
	}
	return dir, nil
}

// ReadPublicKey returns the cached RSA public key for feedURL if it exists, is
// younger than the configured TTL, and decodes as a valid RSA public key.
func (c *Cache) ReadPublicKey(feedURL *url.URL) (string, bool) {
	if c == nil {
		return "", false
	}
	path, err := c.PublicKeyPath(feedURL)
	if err != nil {
		return "", false
	}
	body, info, err := readFileAtomic(path, maxPublicKeyBytes)
	if err != nil {
		return "", false
	}
	age := c.now().Sub(info.ModTime())
	if age < 0 || age >= c.ttl() {
		return "", false
	}
	key, err := canonicalPublicKey(body)
	if err != nil {
		return "", false
	}
	return key, true
}

// WritePublicKey validates key as an RSA public key and stores it atomically at
// the per-Feed public_key.pem path.
func (c *Cache) WritePublicKey(feedURL *url.URL, key string) error {
	if c == nil {
		return errors.New("hex cache is nil")
	}
	canonical, err := canonicalPublicKey([]byte(key))
	if err != nil {
		return err
	}
	path, err := c.PublicKeyPath(feedURL)
	if err != nil {
		return err
	}
	if err := ensurePrivateDir(filepath.Dir(path)); err != nil {
		return err
	}
	ts := c.now().Truncate(time.Second)
	return writeAtomicFile(path, []byte(canonical), 0o600, ts)
}

// InvalidateRegistryCache removes cached Hex and Rebar3 registry metadata for
// feedURL after its public key has rotated so both clients re-verify registry
// records against the new key.
func (c *Cache) InvalidateRegistryCache(feedURL *url.URL) {
	if c == nil {
		return
	}
	feedDir, err := c.FeedDir(feedURL)
	if err != nil {
		return
	}
	for _, rel := range []string{
		filepath.Join("hex", "cache.bin"),
		filepath.Join("hex", "cache.ets"),
		filepath.Join("rebar3", "hex", "packages.idx"),
		filepath.Join("rebar3", "hex", repositoryName, "packages.idx"),
	} {
		_ = os.Remove(filepath.Join(feedDir, rel))
	}
}

// CachedPublicKey wraps fetch with the per-Feed on-disk public_key.pem cache.
// On a fresh cache hit, fetch is skipped. On a miss, fetch runs and the
// returned key is saved atomically (cache write errors are ignored so read-only
// environments continue to work). When onResolved is non-nil it receives the
// Feed URL, the resolved key, and whether it came from the cache.
func (c *Cache) CachedPublicKey(fetch PublicKeySource, onResolved func(feedURL *url.URL, key string, fromCache bool)) PublicKeySource {
	return func(reference string, feedURL *url.URL, token string) (string, error) {
		if c != nil {
			if key, ok := c.ReadPublicKey(feedURL); ok {
				if onResolved != nil {
					onResolved(feedURL, key, true)
				}
				return key, nil
			}
		}
		key, err := fetch(reference, feedURL, token)
		if err != nil {
			return "", err
		}
		if c != nil && key != "" {
			_ = c.WritePublicKey(feedURL, key)
		}
		if onResolved != nil {
			onResolved(feedURL, key, false)
		}
		return key, nil
	}
}

func (c *Cache) baseDir() (string, error) {
	fn := os.UserCacheDir
	if c != nil && c.BaseDir != nil {
		fn = c.BaseDir
	}
	dir, err := fn()
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(dir) == "" {
		return "", errors.New("user cache directory is empty")
	}
	return dir, nil
}

func (c *Cache) now() time.Time {
	if c != nil && c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Cache) ttl() time.Duration {
	if c != nil && c.PublicKeyTTL > 0 {
		return c.PublicKeyTTL
	}
	return PublicKeyCacheTTL
}

func ensurePrivateDir(dir string) error {
	if info, err := os.Stat(dir); err == nil && info.IsDir() {
		if runtime.GOOS == "windows" || info.Mode().Perm() == 0o700 {
			return nil
		}
		return os.Chmod(dir, 0o700)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		return nil
	}
	return os.Chmod(dir, 0o700)
}

func writeAtomicFileIfChanged(path string, content []byte, perm fs.FileMode) error {
	existing, info, err := readFileAtomic(path, int64(len(content)))
	if err == nil && bytes.Equal(existing, content) &&
		(runtime.GOOS == "windows" || info.Mode().Perm() == perm) {
		return nil
	}
	return writeAtomicFile(path, content, perm, time.Time{})
}

func writeAtomicFile(path string, content []byte, perm fs.FileMode, modTime time.Time) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+"-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	_, writeErr := tmp.Write(content)
	if writeErr == nil {
		writeErr = tmp.Sync()
	}
	closeErr := tmp.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	if !modTime.IsZero() {
		if err := os.Chtimes(tmpPath, modTime, modTime); err != nil {
			return err
		}
	}
	if err := renameAtomic(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// openForReadAtomic opens path for reading, retrying briefly on Windows where
// a concurrent atomic rename can transiently return a sharing violation.
func openForReadAtomic(path string) (*os.File, error) {
	file, err := os.Open(path)
	if err == nil || runtime.GOOS != "windows" || errors.Is(err, os.ErrNotExist) {
		return file, err
	}
	for attempt := 0; attempt < 25; attempt++ {
		time.Sleep(5 * time.Millisecond)
		file, err = os.Open(path)
		if err == nil || errors.Is(err, os.ErrNotExist) {
			return file, err
		}
	}
	return nil, err
}

func readFileAtomic(path string, maxBytes int64) ([]byte, fs.FileInfo, error) {
	file, err := openForReadAtomic(path)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() || (maxBytes > 0 && info.Size() > maxBytes) {
		return nil, info, errors.New("unexpected cache file")
	}
	var reader io.Reader = file
	if maxBytes > 0 {
		reader = io.LimitReader(file, maxBytes+1)
	}
	body, err := io.ReadAll(reader)
	if err != nil {
		return nil, info, err
	}
	if maxBytes > 0 && int64(len(body)) > maxBytes {
		return nil, info, errors.New("cache file too large")
	}
	return body, info, nil
}

func renameAtomic(src string, dst string) error {
	err := os.Rename(src, dst)
	if err == nil || runtime.GOOS != "windows" {
		return err
	}
	for attempt := 0; attempt < 25; attempt++ {
		time.Sleep(5 * time.Millisecond)
		if err = os.Rename(src, dst); err == nil {
			return nil
		}
	}
	return err
}
