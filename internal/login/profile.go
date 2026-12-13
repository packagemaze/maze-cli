package login

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"

	"github.com/packagemaze/maze-cli/internal/endpoint"
)

var profileNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// Profile is one saved sign-in. The file holding it is readable by its owner only.
type Profile struct {
	APIURL string `json:"api_url"`
	// PackageClientURL is the Package Client Domain the Token was saved for.
	PackageClientURL string `json:"package_client_url,omitempty"`
	Organization     string `json:"organization"`
	Token            string `json:"token"`
	TokenID          string `json:"token_id"`
	ExpiresAt        string `json:"expires_at"`
}

type credentialsFile struct {
	Profiles map[string]Profile `json:"profiles"`
}

// CredentialsPath is where maze keeps its profiles: the user's config directory, never the working tree.
func CredentialsPath(configDir string) string {
	return filepath.Join(configDir, "packagemaze", "credentials.json")
}

func ValidProfileName(name string) bool {
	return profileNamePattern.MatchString(name)
}

// SaveProfile replaces one profile and keeps the others, writing the file atomically with mode 0600.
func SaveProfile(path string, name string, profile Profile) error {
	if !ValidProfileName(name) {
		return errors.New("profile name must be 1-64 letters, numbers, dots, underscores or hyphens")
	}
	if !endpoint.ValidFeedSegment(profile.Organization) {
		return errors.New("profile Organization must be a valid Organization slug")
	}
	profiles, err := LoadProfiles(path)
	if err != nil {
		return err
	}
	profiles[name] = profile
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
