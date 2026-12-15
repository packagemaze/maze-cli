//go:build linux

package keystore

import "os"

// Default returns the Linux Secret Service secret store.
func Default() Store {
	return newLinuxSecretServiceStore(os.LookupEnv, osCommandRunner())
}
