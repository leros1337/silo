package identity

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/leros1337/silo/agent/internal/proto"
	"github.com/leros1337/silo/agent/internal/secretstore"
)

func legacyFile(t *testing.T) (string, *proto.Identity) {
	t.Helper()
	id, _ := proto.GenerateIdentity()
	raw, _ := json.Marshal(id)
	p := filepath.Join(t.TempDir(), "identity.json")
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return p, id
}

func stored(t *testing.T, b secretstore.Backend) *proto.Identity {
	t.Helper()
	raw, err := b.Load()
	if err != nil {
		t.Fatal(err)
	}
	var id proto.Identity
	if err := json.Unmarshal(raw, &id); err != nil {
		t.Fatal(err)
	}
	return &id
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

func TestMissingWithoutCreate(t *testing.T) {
	m := &secretstore.Memory{}
	_, _, err := Load(Options{Backend: m, LegacyPath: filepath.Join(t.TempDir(), "identity.json")})
	if !errors.Is(err, ErrNoIdentity) {
		t.Fatalf("got %v", err)
	}
	if _, err := m.Load(); !errors.Is(err, secretstore.ErrNotFound) {
		t.Fatal("backend must stay empty")
	}
}

func TestCreateThenLoad(t *testing.T) {
	m := &secretstore.Memory{}
	legacy := filepath.Join(t.TempDir(), "identity.json")
	a, st, err := Load(Options{Backend: m, LegacyPath: legacy, Create: true})
	if err != nil || st != Created {
		t.Fatalf("create: %v %v", st, err)
	}
	b, st, err := Load(Options{Backend: m, LegacyPath: legacy, Create: true})
	if err != nil || st != Loaded || b.ID() != a.ID() {
		t.Fatalf("load: %v %v", st, err)
	}
	if exists(legacy) {
		t.Fatal("no plaintext file may be written")
	}
}

func TestMigration(t *testing.T) {
	legacy, want := legacyFile(t)
	m := &secretstore.Memory{}
	got, st, err := Load(Options{Backend: m, LegacyPath: legacy})
	if err != nil || st != Migrated || got.ID() != want.ID() {
		t.Fatalf("migrate: %v %v", st, err)
	}
	if stored(t, m).ID() != want.ID() {
		t.Fatal("backend holds a different identity")
	}
	if exists(legacy) {
		t.Fatal("plaintext identity must be removed after migration")
	}
}

func TestMigrationFailuresKeepTheFile(t *testing.T) {
	cases := map[string]*secretstore.Memory{
		"save fails":        {SaveErr: errors.New("user denied")},
		"read-back differs": {Mangle: true},
	}
	for name, m := range cases {
		t.Run(name, func(t *testing.T) {
			legacy, want := legacyFile(t)
			before, _ := os.ReadFile(legacy)
			if _, _, err := Load(Options{Backend: m, LegacyPath: legacy, Create: true}); err == nil {
				t.Fatal("expected error")
			}
			after, err := os.ReadFile(legacy)
			if err != nil || string(after) != string(before) {
				t.Fatal("legacy file must be untouched")
			}
			if raw, err := m.Load(); err == nil {
				var id proto.Identity
				if json.Unmarshal(raw, &id) == nil && id.ID() != want.ID() {
					t.Fatal("a different identity was left in the backend")
				}
			}
		})
	}
}

func TestBackendErrorsAreFatal(t *testing.T) {
	legacy := filepath.Join(t.TempDir(), "identity.json")
	m := &secretstore.Memory{LoadErr: errors.New("keychain locked")}
	if _, _, err := Load(Options{Backend: m, LegacyPath: legacy, Create: true}); err == nil || errors.Is(err, ErrNoIdentity) {
		t.Fatalf("got %v", err)
	}
	m = &secretstore.Memory{}
	_ = m.Save([]byte("{not json"))
	if _, _, err := Load(Options{Backend: m, LegacyPath: legacy, Create: true}); err == nil {
		t.Fatal("corrupt stored identity must not be replaced")
	}
	if raw, _ := m.Load(); string(raw) != "{not json" {
		t.Fatal("corrupt item was overwritten")
	}
}

func TestCorruptLegacyIsFatal(t *testing.T) {
	p := filepath.Join(t.TempDir(), "identity.json")
	_ = os.WriteFile(p, []byte(`{"kem":"AA"}`), 0o600)
	if _, _, err := Load(Options{Backend: &secretstore.Memory{}, LegacyPath: p, Create: true}); err == nil {
		t.Fatal("expected error")
	}
	if !exists(p) {
		t.Fatal("legacy file must be kept")
	}
}

func TestBackendAndLegacyBothPresent(t *testing.T) {
	legacy, id := legacyFile(t)
	m := &secretstore.Memory{}
	raw, _ := json.Marshal(id)
	_ = m.Save(raw)
	got, st, err := Load(Options{Backend: m, LegacyPath: legacy})
	if err != nil || st != Loaded || got.ID() != id.ID() || exists(legacy) {
		t.Fatalf("same identity: %v %v exists=%v", st, err, exists(legacy))
	}

	legacy2, _ := legacyFile(t) // a different identity
	got, _, err = Load(Options{Backend: m, LegacyPath: legacy2})
	if err != nil || got.ID() != id.ID() || !exists(legacy2) {
		t.Fatalf("different identity: backend must win and the file be kept: %v", err)
	}
}

func TestFileBackendAtLegacyPath(t *testing.T) {
	legacy, want := legacyFile(t)
	f := &secretstore.File{Path: legacy}
	got, st, err := Load(Options{Backend: f, LegacyPath: legacy})
	if err != nil || st != Loaded || got.ID() != want.ID() || !exists(legacy) {
		t.Fatalf("file backend: %v %v", st, err)
	}
}

func TestCreateBlocked(t *testing.T) {
	_, _, err := Load(Options{Backend: &secretstore.Memory{}, LegacyPath: filepath.Join(t.TempDir(), "x"), Create: true,
		CreateBlocked: "built without cgo"})
	if err == nil || errors.Is(err, ErrNoIdentity) {
		t.Fatalf("got %v", err)
	}
}
