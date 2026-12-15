//go:build linux

package keystore

import "os"

// Default returns the Linux secret store: Freedesktop Secret Service over
// D-Bus when available, falling back to the in-memory Linux kernel keyring
// (keyctl) in headless sessions without a Secret Service daemon.
func Default() Store {
	primary := newLinuxSecretServiceStore(os.LookupEnv, isUnixSocket, os.Geteuid(), dialDBusSecretService)
	return newLinuxCompositeStore(os.LookupEnv, primary, newLinuxKeyctlStore())
}
