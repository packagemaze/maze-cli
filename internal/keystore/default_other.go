//go:build !darwin && !linux && !windows

package keystore

// Default fails closed on platforms without a supported OS keyring backend.
func Default() Store {
	return UnavailableStore{Reason: "no OS keyring backend is supported on this platform"}
}
