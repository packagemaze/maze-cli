//go:build darwin

package keystore

// Default returns the macOS Keychain secret store.
func Default() Store {
	return newMacOSStore(osCommandRunner())
}
