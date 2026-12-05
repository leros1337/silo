//go:build !darwin || !cgo

package secretstore

// KeychainSupported reports whether this build can use the macOS Keychain
// (darwin with cgo only).
const KeychainSupported = false

func newKeychain(string, string) Backend { return nil }
