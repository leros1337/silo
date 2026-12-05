// Package secretstore keeps one small secret blob (the desktop identity JSON)
// in an OS-protected store: the macOS Keychain, Windows DPAPI, or a 0600 file.
package secretstore

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sync"

	"github.com/leros1337/silo/agent/internal/fsutil"
)

// ErrNotFound means the store holds no item (and only that: every other
// error must be treated as fatal by callers).
var ErrNotFound = errors.New("secretstore: item not found")

const (
	KeychainService = "com.leros1337.silo.agent"
	keychainLabel   = "Silo agent identity"
	dpapiEntropy    = "silo-agent identity v1"
	// FileName is the plaintext identity (file backend / legacy location).
	FileName  = "identity.json"
	dpapiName = "identity.dpapi"
)

// Backend stores one secret blob.
type Backend interface {
	Name() string     // "keychain" | "dpapi" | "file" | "memory"
	Location() string // human-readable location for `status`
	Load() ([]byte, error)
	Save(data []byte) error
	Delete() error // nil when nothing is stored
}

// KeychainAccount is the Keychain account for a config dir: "identity" for the
// default dir, "identity:<8 hex of sha256(dir)>" otherwise, so separate homes
// never share an identity.
func KeychainAccount(dir, defaultDir string) string {
	if filepath.Clean(dir) == filepath.Clean(defaultDir) {
		return "identity"
	}
	sum := sha256.Sum256([]byte(filepath.Clean(dir)))
	return "identity:" + hex.EncodeToString(sum[:])[:8]
}

// Resolved is the outcome of Resolve.
type Resolved struct {
	Backend Backend
	// Fallback is set when the requested OS store is unavailable in this
	// build and the file backend is used instead; Warning explains why.
	Fallback bool
	Warning  string
}

// Resolve maps config identity_store (auto | keychain | dpapi | file) to a
// backend for config dir dir.
func Resolve(kind, dir, defaultDir string) (Resolved, error) {
	file := &File{Path: filepath.Join(dir, FileName)}
	keychain := func() Resolved {
		if !KeychainSupported {
			return Resolved{Backend: file, Fallback: true,
				Warning: "this silo-agent was built without cgo and cannot use the macOS Keychain; using " + file.Path}
		}
		return Resolved{Backend: newKeychain(KeychainService, KeychainAccount(dir, defaultDir))}
	}
	switch kind {
	case "", "auto":
		switch runtime.GOOS {
		case "darwin":
			return keychain(), nil
		case "windows":
			return Resolved{Backend: newDPAPI(filepath.Join(dir, dpapiName))}, nil
		}
		return Resolved{Backend: file}, nil
	case "file":
		return Resolved{Backend: file}, nil
	case "keychain":
		if runtime.GOOS != "darwin" {
			return Resolved{}, errors.New("secretstore: identity_store \"keychain\" is only available on macOS")
		}
		return keychain(), nil
	case "dpapi":
		if runtime.GOOS != "windows" {
			return Resolved{}, errors.New("secretstore: identity_store \"dpapi\" is only available on Windows")
		}
		return Resolved{Backend: newDPAPI(filepath.Join(dir, dpapiName))}, nil
	}
	return Resolved{}, fmt.Errorf("secretstore: unknown identity_store %q (auto | keychain | dpapi | file)", kind)
}

// File stores the blob in a 0600 file (written atomically).
type File struct{ Path string }

func (f *File) Name() string     { return "file" }
func (f *File) Location() string { return f.Path }

func (f *File) Load() ([]byte, error) {
	b, err := os.ReadFile(f.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNotFound
	}
	return b, err
}

func (f *File) Save(data []byte) error { return fsutil.WriteFileAtomic(f.Path, data, 0o600) }

func (f *File) Delete() error {
	if err := os.Remove(f.Path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// Memory is an in-memory backend for tests, with fault injection.
type Memory struct {
	LoadErr error // returned by Load (when set)
	SaveErr error // returned by Save (when set)
	Mangle  bool  // store a corrupted copy (read-back verification tests)

	mu   sync.Mutex
	data []byte
	has  bool
}

func (m *Memory) Name() string     { return "memory" }
func (m *Memory) Location() string { return "memory" }

func (m *Memory) Load() ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.LoadErr != nil {
		return nil, m.LoadErr
	}
	if !m.has {
		return nil, ErrNotFound
	}
	return bytes.Clone(m.data), nil
}

func (m *Memory) Save(data []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.SaveErr != nil {
		return m.SaveErr
	}
	m.data, m.has = bytes.Clone(data), true
	if m.Mangle && len(m.data) > 0 {
		m.data[len(m.data)/2] ^= 0xff
	}
	return nil
}

func (m *Memory) Delete() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.data, m.has = nil, false
	return nil
}
