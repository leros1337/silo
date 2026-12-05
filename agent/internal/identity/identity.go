// Package identity loads the desktop identity from a secretstore backend,
// creating it on first use and migrating a legacy plaintext identity.json.
//
// A new identity unpairs every phone, so this package never creates one unless
// the backend positively reports "not found" and no legacy file exists.
package identity

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/leros1337/silo/agent/internal/fsutil"
	"github.com/leros1337/silo/agent/internal/proto"
	"github.com/leros1337/silo/agent/internal/secretstore"
)

// Status says how Load obtained the identity.
type Status string

const (
	Loaded   Status = "loaded"
	Created  Status = "created"
	Migrated Status = "migrated"
)

// ErrNoIdentity means no identity exists and Create was not requested.
var ErrNoIdentity = errors.New("identity: no desktop identity; run `silo-agent init` first")

// Options configures Load.
type Options struct {
	Backend secretstore.Backend
	// LegacyPath is the plaintext identity.json to migrate from.
	LegacyPath string
	// Create allows generating a new identity when none exists.
	Create bool
	// CreateBlocked, when non-empty, forbids creating and explains why
	// (e.g. the configured OS store is unavailable in this build).
	CreateBlocked string
	Log           *slog.Logger
}

// Load returns the identity, creating or migrating it as needed.
func Load(o Options) (*proto.Identity, Status, error) {
	log := o.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	b := o.Backend
	legacy := o.LegacyPath
	if f, ok := b.(*secretstore.File); ok && legacy != "" && filepath.Clean(f.Path) == filepath.Clean(legacy) {
		legacy = "" // the backend *is* the plaintext file: nothing to migrate
	}

	raw, err := b.Load()
	switch {
	case err == nil:
		id, err := parse(raw)
		if err != nil {
			return nil, "", fmt.Errorf("identity: stored identity in %s is unreadable (not replacing it): %w", b.Location(), err)
		}
		cleanupLegacy(legacy, id, log)
		return id, Loaded, nil
	case !errors.Is(err, secretstore.ErrNotFound):
		return nil, "", fmt.Errorf("identity: reading %s: %w", b.Location(), err)
	}

	// Nothing stored yet: migrate the legacy file if there is one.
	if legacy != "" {
		lraw, err := os.ReadFile(legacy)
		switch {
		case err == nil:
			return migrate(b, legacy, lraw, log)
		case !errors.Is(err, fs.ErrNotExist):
			return nil, "", fmt.Errorf("identity: reading %s: %w", legacy, err)
		}
	}

	if !o.Create {
		return nil, "", ErrNoIdentity
	}
	if o.CreateBlocked != "" {
		return nil, "", fmt.Errorf("identity: refusing to create a new identity: %s", o.CreateBlocked)
	}
	id, err := proto.GenerateIdentity()
	if err != nil {
		return nil, "", err
	}
	if err := store(b, id); err != nil {
		return nil, "", err
	}
	log.Info("created desktop identity", "id", id.ID(), "store", b.Name())
	return id, Created, nil
}

func parse(raw []byte) (*proto.Identity, error) {
	var id proto.Identity
	if err := json.Unmarshal(raw, &id); err != nil {
		return nil, err
	}
	return &id, nil
}

// store saves id and verifies it by reading it back. A bad item it just
// wrote is deleted.
func store(b secretstore.Backend, id *proto.Identity) error {
	raw, err := json.Marshal(id)
	if err != nil {
		return err
	}
	if err := b.Save(raw); err != nil {
		return fmt.Errorf("identity: saving to %s: %w", b.Location(), err)
	}
	back, err := b.Load()
	if err != nil {
		return fmt.Errorf("identity: reading back from %s: %w", b.Location(), err)
	}
	got, err := parse(back)
	if err != nil || got.ID() != id.ID() {
		_ = b.Delete()
		return fmt.Errorf("identity: read-back from %s does not match what was written", b.Location())
	}
	return nil
}

func migrate(b secretstore.Backend, legacy string, raw []byte, log *slog.Logger) (*proto.Identity, Status, error) {
	id, err := parse(raw)
	if err != nil {
		return nil, "", fmt.Errorf("identity: %s is unreadable (left in place): %w", legacy, err)
	}
	if err := store(b, id); err != nil {
		return nil, "", fmt.Errorf("identity: migration to %s failed, %s left in place: %w", b.Name(), legacy, err)
	}
	if err := fsutil.WipeAndRemove(legacy); err != nil {
		// The identity is safely stored; a leftover plaintext copy is a
		// problem to surface, not a reason to fail startup.
		log.Error("identity migrated but the plaintext file could not be removed; delete it manually",
			"path", legacy, "err", err)
	}
	log.Info("migrated desktop identity out of plaintext", "id", id.ID(), "to", b.Location(), "removed", legacy)
	return id, Migrated, nil
}

// cleanupLegacy removes a leftover plaintext copy of the stored identity.
// A different identity in the file is kept and reported.
func cleanupLegacy(legacy string, stored *proto.Identity, log *slog.Logger) {
	if legacy == "" {
		return
	}
	raw, err := os.ReadFile(legacy)
	if err != nil {
		return
	}
	old, err := parse(raw)
	if err != nil || old.ID() != stored.ID() {
		log.Warn("ignoring a plaintext identity.json that differs from the stored identity", "path", legacy)
		return
	}
	if err := fsutil.WipeAndRemove(legacy); err != nil {
		log.Error("could not remove the plaintext identity copy", "path", legacy, "err", err)
		return
	}
	log.Info("removed leftover plaintext identity copy", "path", legacy)
}
