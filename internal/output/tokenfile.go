package output

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// WriteTokenFile writes token to path with mode 0600, refusing symlinks at
// path or its parent directory.
func WriteTokenFile(path string, token string) error {
	target := strings.TrimSpace(path)
	if target == "" {
		return errors.New("--output-file must not be empty")
	}
	if err := validateLineValue("token", token); err != nil {
		return err
	}
	parent := filepath.Dir(target)
	parentInfo, err := os.Lstat(parent)
	if err != nil {
		return fmt.Errorf("inspect output directory: %w", err)
	}
	if parentInfo.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("output directory %s must not be a symlink", parent)
	}
	if !parentInfo.IsDir() {
		return fmt.Errorf("output directory %s is not a directory", parent)
	}
	if info, err := os.Lstat(target); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("output file %s must not be a symlink", target)
		}
		if info.IsDir() {
			return fmt.Errorf("output file %s is a directory", target)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect output file: %w", err)
	}
	tmp, err := os.CreateTemp(parent, ".maze-token-*")
	if err != nil {
		return fmt.Errorf("create temporary token file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("set permissions on token file: %w", err)
	}
	if _, err := tmp.WriteString(token); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write token file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close token file: %w", err)
	}
	if err := os.Rename(tmpPath, target); err != nil {
		return fmt.Errorf("move token file into place: %w", err)
	}
	cleanup = false
	return nil
}
