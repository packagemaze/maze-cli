package login

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/packagemaze/maze-cli/internal/endpoint"
	"github.com/packagemaze/maze-cli/internal/keystore"
	"github.com/packagemaze/maze-cli/internal/servertext"
)

const SecretBackendKeyring = "keyring"

var profileNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// ProfileFeed records non-secret Feed metadata associated with a saved profile.
type ProfileFeed struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	ArtifactProtocol string `json:"artifact_protocol,omitempty"`
	FeedBaseURL      string `json:"feed_base_url,omitempty"`
}

// Profile is one saved sign-in's non-secret metadata. The Token Secret itself
// lives in the OS keyring and is never written to credentials.json.
type Profile struct {
	APIURL string `json:"api_url"`
	// PackageClientURL is the Package Client Domain the Token was saved for.
	PackageClientURL string        `json:"package_client_url,omitempty"`
	Organization     string        `json:"organization"`
	UserLogin        string        `json:"user_login,omitempty"`
	SecretBackend    string        `json:"secret_backend,omitempty"`
	Feeds            []ProfileFeed `json:"feeds,omitempty"`
	// Token is populated only when loading a legacy credentials.json written by
	// an older maze version; SaveProfile always clears it before writing.
	Token     string `json:"token,omitempty"`
	TokenID   string `json:"token_id"`
	ExpiresAt string `json:"expires_at"`
}

type credentialsFile struct {
	Profiles map[string]Profile `json:"profiles"`
}

// CredentialsPath is where maze keeps its profile metadata: the user's config
// directory, never the working tree.
func CredentialsPath(configDir string) string {
	return filepath.Join(configDir, "packagemaze", "credentials.json")
}

func ValidProfileName(name string) bool {
	return profileNamePattern.MatchString(name)
}

// SaveProfile replaces one profile's non-secret metadata and keeps the others,
// writing the file atomically with mode 0600. Any plaintext Token field is
// stripped before writing so secrets never reach disk.
func SaveProfile(path string, name string, profile Profile) error {
	if err := validateProfileForSave(name, profile); err != nil {
		return err
	}
	profiles, err := LoadProfiles(path)
	if err != nil {
		return err
	}
	profile.Token = ""
	profiles[name] = profile
	return writeProfiles(path, profiles)
}

// SaveProfileWithSecret stores the Token Secret in the OS keyring (plus native
// Python keyring entries for any PyPI Feeds on the profile) and writes only
// non-secret profile metadata to credentials.json. It fails closed when the OS
// keyring is unavailable and never falls back to plaintext on disk.
func SaveProfileWithSecret(path string, name string, profile Profile, secret string, store keystore.Store) error {
	if err := validateProfileForSave(name, profile); err != nil {
		return err
	}
	token := strings.TrimSpace(secret)
	if token == "" {
		return errors.New("Token Secret must not be empty")
	}
	if store == nil {
		return fmt.Errorf("%w: no OS keyring backend is configured", keystore.ErrUnavailable)
	}
	if err := store.Set(keystore.ProfileService, name, token); err != nil {
		return err
	}
	storedPyPI := make([]string, 0, len(profile.Feeds))
	for _, feed := range profile.Feeds {
		if !strings.EqualFold(strings.TrimSpace(feed.ArtifactProtocol), "pypi") {
			continue
		}
		service := keystore.PyPIKeyringService(feed.FeedBaseURL)
		if service == "" {
			continue
		}
		if err := store.Set(service, keystore.PyPIKeyringAccount, token); err != nil {
			_ = store.Delete(keystore.ProfileService, name)
			for _, prev := range storedPyPI {
				_ = store.Delete(prev, keystore.PyPIKeyringAccount)
			}
			return err
		}
		storedPyPI = append(storedPyPI, service)
	}
	profile.SecretBackend = SecretBackendKeyring
	profile.Token = ""
	if err := SaveProfile(path, name, profile); err != nil {
		_ = store.Delete(keystore.ProfileService, name)
		for _, prev := range storedPyPI {
			_ = store.Delete(prev, keystore.PyPIKeyringAccount)
		}
		return err
	}
	return nil
}

// LoadProfileSecret resolves the Token Secret for a saved profile from the OS
// keyring. When reading a legacy plaintext credentials.json entry, it migrates
// the secret into the OS keyring and scrubs the plaintext field only when
// migrateLegacy is true (read-only commands such as maze doctor pass false).
func LoadProfileSecret(path string, name string, profile Profile, store keystore.Store, migrateLegacy bool) (string, error) {
	if legacy := strings.TrimSpace(profile.Token); legacy != "" {
		if migrateLegacy && store != nil {
			// Best-effort migration off plaintext disk storage; if the keyring
			// is unavailable in this session, still return the legacy secret so
			// existing users are not locked out until they log in again.
			_ = SaveProfileWithSecret(path, name, profile, legacy, store)
		}
		return legacy, nil
	}
	if store == nil {
		return "", fmt.Errorf("profile %s in %s requires an OS keyring, but none is available (%w)", servertext.Line(name), path, keystore.ErrUnavailable)
	}
	secret, err := store.Get(keystore.ProfileService, name)
	if errors.Is(err, keystore.ErrNotFound) {
		return "", fmt.Errorf("profile %s in %s holds no Token in the OS keyring; run maze auth login --org %s --profile %s", servertext.Line(name), path, servertext.Line(profile.Organization), servertext.Line(name))
	}
	if err != nil {
		return "", fmt.Errorf("read Token for profile %s from OS keyring: %w", servertext.Line(name), err)
	}
	token := strings.TrimSpace(secret)
	if token == "" {
		return "", fmt.Errorf("profile %s in %s holds no Token in the OS keyring; run maze auth login --org %s --profile %s", servertext.Line(name), path, servertext.Line(profile.Organization), servertext.Line(name))
	}
	return token, nil
}

// DeleteProfileWithSecret removes a saved profile from credentials.json and
// deletes its Token from the OS keyring (along with any PyPI keyring entries
// not shared by another remaining profile).
func DeleteProfileWithSecret(path string, name string, store keystore.Store) (Profile, error) {
	if !ValidProfileName(name) {
		return Profile{}, errors.New("profile name must be 1-64 letters, numbers, dots, underscores or hyphens")
	}
	profiles, err := LoadProfiles(path)
	if err != nil {
		return Profile{}, err
	}
	removed, ok := profiles[name]
	if !ok {
		return Profile{}, fmt.Errorf("profile %s is not in %s", servertext.Line(name), path)
	}
	delete(profiles, name)

	if store != nil {
		if err := store.Delete(keystore.ProfileService, name); err != nil && !errors.Is(err, keystore.ErrNotFound) {
			return Profile{}, fmt.Errorf("remove Token for profile %s from OS keyring: %w", servertext.Line(name), err)
		}
		remainingPyPI := map[string]bool{}
		for _, other := range profiles {
			for _, feed := range other.Feeds {
				if strings.EqualFold(strings.TrimSpace(feed.ArtifactProtocol), "pypi") {
					if svc := keystore.PyPIKeyringService(feed.FeedBaseURL); svc != "" {
						remainingPyPI[svc] = true
					}
				}
			}
		}
		for _, feed := range removed.Feeds {
			if !strings.EqualFold(strings.TrimSpace(feed.ArtifactProtocol), "pypi") {
				continue
			}
			svc := keystore.PyPIKeyringService(feed.FeedBaseURL)
			if svc == "" || remainingPyPI[svc] {
				continue
			}
			if err := store.Delete(svc, keystore.PyPIKeyringAccount); err != nil && !errors.Is(err, keystore.ErrNotFound) {
				return Profile{}, fmt.Errorf("remove PyPI Token for %s from OS keyring: %w", servertext.Line(svc), err)
			}
		}
	}
	if err := writeProfiles(path, profiles); err != nil {
		return Profile{}, err
	}
	return removed, nil
}

// LoadProfiles reads every saved profile; a missing file means none.
func LoadProfiles(path string) (map[string]Profile, error) {
	content, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]Profile{}, nil
	}
	if err != nil {
		return nil, err
	}
	var file credentialsFile
	if err := json.Unmarshal(content, &file); err != nil {
		return nil, fmt.Errorf("%s is not a maze credentials file: %w", path, err)
	}
	if file.Profiles == nil {
		return map[string]Profile{}, nil
	}
	return file.Profiles, nil
}

func validateProfileForSave(name string, profile Profile) error {
	if !ValidProfileName(name) {
		return errors.New("profile name must be 1-64 letters, numbers, dots, underscores or hyphens")
	}
	if !endpoint.ValidFeedSegment(profile.Organization) {
		return errors.New("profile Organization must be a valid Organization slug")
	}
	return nil
}

func writeProfiles(path string, profiles map[string]Profile) error {
	file := credentialsFile{Profiles: profiles}
	encoded, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), ".credentials-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(temporary.Name())
	if err := temporary.Chmod(0o600); err != nil {
		temporary.Close()
		return err
	}
	if _, err := temporary.Write(append(encoded, '\n')); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(temporary.Name(), path)
}
