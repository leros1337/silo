//go:build darwin && cgo

package secretstore

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"testing"
)

// TestKeychainIntegration talks to the real login Keychain. It is opt-in:
//
//	SILO_KEYCHAIN_TEST=1 go test ./internal/secretstore -run Keychain -v
//
// It uses a unique service name and always deletes its item.
func TestKeychainIntegration(t *testing.T) {
	if os.Getenv("SILO_KEYCHAIN_TEST") != "1" {
		t.Skip("set SILO_KEYCHAIN_TEST=1 to run against the real Keychain")
	}
	suffix := make([]byte, 6)
	_, _ = rand.Read(suffix)
	k := &Keychain{Service: "com.leros1337.silo.agent.test." + hex.EncodeToString(suffix), Account: "identity"}
	t.Cleanup(func() {
		if err := k.Delete(); err != nil {
			t.Errorf("cleanup: %v", err)
		}
	})
	exercise(t, k)

	// Binary-safe round trip.
	blob := make([]byte, 300)
	_, _ = rand.Read(blob)
	if err := k.Save(blob); err != nil {
		t.Fatal(err)
	}
	got, err := k.Load()
	if err != nil || string(got) != string(blob) {
		t.Fatalf("binary round trip: %v", err)
	}
}
