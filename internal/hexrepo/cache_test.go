package hexrepo

import (
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestFeedCacheKeyNormalizesAndSeparatesFeeds(t *testing.T) {
	a := FeedCacheKey(mustURL(t, "https://pkg.packagemaze.com/acme/hex"))
	b := FeedCacheKey(mustURL(t, "HTTPS://PKG.PACKAGEMAZE.COM/acme/hex/"))
	other := FeedCacheKey(mustURL(t, "https://pkg.packagemaze.com/acme/other"))
	if len(a) != 64 || a != b {
		t.Fatalf("keys = %q vs %q", a, b)
	}
	if a == other {
		t.Fatalf("distinct feeds collided: %q", a)
	}
	if FeedCacheKey(nil) != "" {
		t.Fatalf("nil URL produced non-empty key")
	}
}

func TestPublicKeyCacheRespects24HourTTLAndValidatesContents(t *testing.T) {
	root := t.TempDir()
	now := time.Date(2026, 11, 26, 10, 0, 0, 0, time.UTC)
	cache := &Cache{
		BaseDir: func() (string, error) { return root, nil },
		Now:     func() time.Time { return now },
	}
	feedURL := mustURL(t, "https://pkg.packagemaze.com/acme/hex")
	keyA := publicKeyPEM(t, rsaKey(t, 2048))
	keyB := publicKeyPEM(t, rsaKey(t, 2048))

	currentKey := keyA
	var fetches int
	var lastFromCache bool
	source := cache.CachedPublicKey(func(reference string, u *url.URL, token string) (string, error) {
		fetches++
		if reference != "acme/hex" || u.String() != feedURL.String() || token != feedToken {
			t.Errorf("unexpected fetch args: %s %s %s", reference, u, token)
		}
		return currentKey, nil
	}, func(_ *url.URL, _ string, fromCache bool) {
		lastFromCache = fromCache
	})

	// Cold miss populates public_key.pem.
	got, err := source("acme/hex", feedURL, feedToken)
	if err != nil || got != keyA || fetches != 1 || lastFromCache {
		t.Fatalf("cold fetch: got=%q err=%v fetches=%d fromCache=%v", got, err, fetches, lastFromCache)
	}
	keyPath, err := cache.PublicKeyPath(feedURL)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(keyPath, filepath.Join(root, "packagemaze", "hex", FeedCacheKey(feedURL))) {
		t.Fatalf("unexpected key path: %s", keyPath)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(keyPath)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("key file mode = %v, err = %v", info, err)
		}
		dirInfo, err := os.Stat(filepath.Dir(keyPath))
		if err != nil || dirInfo.Mode().Perm() != 0o700 {
			t.Fatalf("key dir mode = %v, err = %v", dirInfo, err)
		}
	}

	// Hit at 23h59m59s uses cached key without fetching.
	currentKey = keyB
	now = now.Add(24*time.Hour - time.Second)
	got, err = source("acme/hex", feedURL, feedToken)
	if err != nil || got != keyA || fetches != 1 || !lastFromCache {
		t.Fatalf("before TTL: got matches keyA=%v err=%v fetches=%d fromCache=%v", got == keyA, err, fetches, lastFromCache)
	}

	// Expiry at exact 24h boundary re-fetches and atomically replaces keyA with keyB.
	now = now.Add(time.Second)
	got, err = source("acme/hex", feedURL, feedToken)
	if err != nil || got != keyB || fetches != 2 || lastFromCache {
		t.Fatalf("at TTL expiry: got matches keyB=%v err=%v fetches=%d fromCache=%v", got == keyB, err, fetches, lastFromCache)
	}

	// Clock rollback (file mtime in the future) is treated as a miss.
	now = now.Add(-time.Minute)
	got, err = source("acme/hex", feedURL, feedToken)
	if err != nil || got != keyB || fetches != 3 || lastFromCache {
		t.Fatalf("clock rollback: err=%v fetches=%d fromCache=%v", err, fetches, lastFromCache)
	}

	// Corrupted cached file is ignored and re-fetched.
	if err := os.WriteFile(keyPath, []byte("not-a-pem-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(keyPath, now, now); err != nil {
		t.Fatal(err)
	}
	got, err = source("acme/hex", feedURL, feedToken)
	if err != nil || got != keyB || fetches != 4 || lastFromCache {
		t.Fatalf("corrupted cache: err=%v fetches=%d fromCache=%v", err, fetches, lastFromCache)
	}
}

func TestPublicKeyCacheFallsBackWhenCacheDirUnavailable(t *testing.T) {
	cache := &Cache{
		BaseDir: func() (string, error) { return "", errors.New("no cache dir") },
	}
	feedURL := mustURL(t, "https://pkg.packagemaze.com/acme/hex")
	key := publicKeyPEM(t, rsaKey(t, 2048))
	fetches := 0
	source := cache.CachedPublicKey(func(string, *url.URL, string) (string, error) {
		fetches++
		return key, nil
	}, nil)
	for i := 1; i <= 2; i++ {
		got, err := source("acme/hex", feedURL, feedToken)
		if err != nil || got != key || fetches != i {
			t.Fatalf("call %d: err=%v fetches=%d", i, err, fetches)
		}
	}
}

func TestInvalidateRegistryCacheRemovesOnlyRegistryIndexes(t *testing.T) {
	root := t.TempDir()
	cache := &Cache{
		BaseDir: func() (string, error) { return root, nil },
	}
	feedURL := mustURL(t, "https://pkg.packagemaze.com/acme/hex")
	key := publicKeyPEM(t, rsaKey(t, 2048))
	if err := cache.WritePublicKey(feedURL, key); err != nil {
		t.Fatal(err)
	}
	hexHome, err := cache.EnsureHexHome(feedURL, HexConfig(feedURL, key))
	if err != nil {
		t.Fatal(err)
	}
	rebarCache, err := cache.EnsureRebarCacheDir(feedURL)
	if err != nil {
		t.Fatal(err)
	}
	indexPaths := []string{
		filepath.Join(hexHome, "cache.bin"),
		filepath.Join(hexHome, "cache.ets"),
		filepath.Join(rebarCache, "hex", "packages.idx"),
		filepath.Join(rebarCache, "hex", "hexpm", "packages.idx"),
	}
	for _, path := range indexPaths {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("stale"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cache.InvalidateRegistryCache(feedURL)
	for _, path := range indexPaths {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s still exists after invalidation: %v", path, err)
		}
	}
	if got, ok := cache.ReadPublicKey(feedURL); !ok || got != key {
		t.Errorf("public_key.pem was unexpectedly affected: ok=%v", ok)
	}
	if _, err := os.Stat(filepath.Join(hexHome, HexConfigFile)); err != nil {
		t.Errorf("hex.config was unexpectedly removed: %v", err)
	}
}

func TestCacheConcurrentWritesNeverCorruptFiles(t *testing.T) {
	root := t.TempDir()
	now := time.Date(2026, 11, 26, 10, 0, 0, 0, time.UTC)
	cache := &Cache{
		BaseDir: func() (string, error) { return root, nil },
		Now:     func() time.Time { return now },
	}
	feedURL := mustURL(t, "https://pkg.packagemaze.com/acme/hex")
	keyA := publicKeyPEM(t, rsaKey(t, 2048))
	keyB := publicKeyPEM(t, rsaKey(t, 2048))
	cfgA := HexConfig(feedURL, keyA)
	cfgB := HexConfig(feedURL, keyB)

	var wg sync.WaitGroup
	var errCount atomic.Int64
	const workers = 16
	const iterations = 15
	for worker := 0; worker < workers; worker++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				key, cfg := keyA, cfgA
				if (id+i)%2 == 1 {
					key, cfg = keyB, cfgB
				}
				if err := cache.WritePublicKey(feedURL, key); err != nil {
					t.Errorf("WritePublicKey: %v", err)
					errCount.Add(1)
					return
				}
				got, ok := cache.ReadPublicKey(feedURL)
				if !ok || (got != keyA && got != keyB) {
					t.Errorf("ReadPublicKey returned corrupt value: ok=%v len=%d", ok, len(got))
					errCount.Add(1)
					return
				}
				hexHome, err := cache.EnsureHexHome(feedURL, cfg)
				if err != nil {
					t.Errorf("EnsureHexHome: %v", err)
					errCount.Add(1)
					return
				}
				raw, _, err := readFileAtomic(filepath.Join(hexHome, HexConfigFile), 64<<10)
				if err != nil || (string(raw) != cfgA && string(raw) != cfgB) {
					t.Errorf("hex.config corrupt: err=%v got=%q", err, string(raw))
					errCount.Add(1)
					return
				}
			}
		}(worker)
	}
	wg.Wait()
	if errCount.Load() != 0 {
		t.Fatalf("concurrent cache operations failed")
	}

	// Ensure no leftover temporary files remain in the feed or hex cache directories.
	feedDir, err := cache.FeedDir(feedURL)
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{feedDir, filepath.Join(feedDir, "hex")} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if strings.HasSuffix(entry.Name(), ".tmp") {
				t.Errorf("leftover temp file in %s: %s", dir, entry.Name())
			}
		}
	}
}

func TestEnsureHexHomeSkipsUnchangedWritesAndScrubsModifiedConfig(t *testing.T) {
	root := t.TempDir()
	cache := &Cache{
		BaseDir: func() (string, error) { return root, nil },
	}
	feedURL := mustURL(t, "https://pkg.packagemaze.com/acme/hex")
	key := publicKeyPEM(t, rsaKey(t, 2048))
	cleanCfg := HexConfig(feedURL, key)

	hexHome, err := cache.EnsureHexHome(feedURL, cleanCfg)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(hexHome, HexConfigFile)
	backdated := time.Now().Add(-10 * time.Minute).Truncate(time.Second)
	if err := os.Chtimes(cfgPath, backdated, backdated); err != nil {
		t.Fatal(err)
	}

	// Calling EnsureHexHome again with identical config must not rewrite/rename hex.config.
	if _, err := cache.EnsureHexHome(feedURL, cleanCfg); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !info.ModTime().Equal(backdated) {
		t.Fatalf("unchanged hex.config was unexpectedly rewritten: modTime=%v, want %v", info.ModTime(), backdated)
	}

	// If something wrote a secret into hex.config, EnsureHexHome atomically restores the clean config.
	const canary = "canary_oauth_secret_xyz"
	if err := os.WriteFile(cfgPath, []byte(cleanCfg+"{'$oauth_token',#{access_token => <<\""+canary+"\">>}}.\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := cache.EnsureHexHome(feedURL, cleanCfg); err != nil {
		t.Fatal(err)
	}
	restored, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(restored) != cleanCfg || strings.Contains(string(restored), canary) {
		t.Fatalf("hex.config was not restored clean: %q", string(restored))
	}
}
