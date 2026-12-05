// Package pairing implements the desktop side of PROTOCOL.md §5.
//
// The `silo-agent pair` CLI creates a session (pairing.json, mode 0600, holding
// only SHA-256(secret)), shows the QR code, and waits. The daemon's inbox
// consumes the session when a valid pair_confirm arrives and marks it used.
package pairing

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"sync"
	"time"

	"github.com/mdp/qrterminal/v3"

	"github.com/leros1337/silo/agent/internal/fsutil"
	"github.com/leros1337/silo/agent/internal/msg"
	"github.com/leros1337/silo/agent/internal/proto"
)

// TTL is how long a pairing secret stays valid.
const TTL = 5 * time.Minute

var (
	ErrNoSession = errors.New("pairing: no pairing session in progress")
	ErrBadSecret = errors.New("pairing: secret does not match")
	ErrExpired   = errors.New("pairing: pairing code expired")
	ErrUsed      = errors.New("pairing: pairing code already used")
)

// Session is pairing.json.
type Session struct {
	SecretHash proto.B64 `json:"secret_sha256"`
	Created    int64     `json:"created"`
	Exp        int64     `json:"exp"`
	Used       bool      `json:"used"`
	PhoneID    string    `json:"phone_id,omitempty"`
}

// NewSession makes a fresh 32-byte secret and its session record.
func NewSession(now time.Time) ([]byte, Session) {
	secret := proto.RandomSecret()
	h := sha256.Sum256(secret)
	return secret, Session{SecretHash: h[:], Created: now.Unix(), Exp: now.Add(TTL).Unix()}
}

// WriteSession writes pairing.json atomically with mode 0600.
func WriteSession(path string, s Session) error {
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(path, raw, 0o600)
}

// ReadSession reads pairing.json (ErrNoSession if absent).
func ReadSession(path string) (Session, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return Session{}, ErrNoSession
	}
	if err != nil {
		return Session{}, err
	}
	var s Session
	if err := json.Unmarshal(raw, &s); err != nil {
		return Session{}, fmt.Errorf("pairing.json: %w", err)
	}
	return s, nil
}

// Verifier is the daemon-side session consumer.
type Verifier struct {
	Path string
	mu   sync.Mutex
}

// Status returns nil when an unused, unexpired session exists, else
// ErrNoSession / ErrUsed / ErrExpired. The inbox calls it before decrypting a
// pair_confirm so unsolicited envelopes are never decrypted.
func (v *Verifier) Status(now time.Time) error {
	s, err := ReadSession(v.Path)
	switch {
	case err != nil:
		return err
	case s.Used:
		return ErrUsed
	case now.Unix() > s.Exp:
		return ErrExpired
	}
	return nil
}

// Consume checks secret against the session in constant time, runs commit
// (storing the phone) and marks the session used. The whole sequence is
// serialized so a secret can be consumed at most once. If commit fails the
// session stays usable.
func (v *Verifier) Consume(secret []byte, phoneID string, now time.Time, commit func() error) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	s, err := ReadSession(v.Path)
	if err != nil {
		return err
	}
	h := sha256.Sum256(secret)
	if len(s.SecretHash) != sha256.Size || subtle.ConstantTimeCompare(h[:], s.SecretHash) != 1 {
		return ErrBadSecret
	}
	if s.Used {
		return ErrUsed
	}
	if now.Unix() > s.Exp {
		return ErrExpired
	}
	if err := commit(); err != nil {
		return err
	}
	s.Used, s.PhoneID = true, phoneID
	return WriteSession(v.Path, s)
}

// Payload builds the QR JSON (§5 step 1).
func Payload(id *proto.Identity, name, goos string, endpoints []string, relay string, secret []byte, exp int64) msg.PairPayload {
	if endpoints == nil {
		endpoints = []string{}
	}
	return msg.PairPayload{V: proto.Version, ID: id.ID(), Name: name, OS: goos, KEM: id.KEMPublic(), Sig: id.SigPublic(),
		Endpoints: endpoints, Relay: relay, Secret: secret, Exp: exp}
}

// RenderQR draws url as a terminal QR code.
func RenderQR(w io.Writer, url string) {
	qrterminal.GenerateWithConfig(url, qrterminal.Config{
		Level:          qrterminal.L,
		Writer:         w,
		HalfBlocks:     true,
		BlackChar:      qrterminal.BLACK_BLACK,
		WhiteBlackChar: qrterminal.WHITE_BLACK,
		WhiteChar:      qrterminal.WHITE_WHITE,
		BlackWhiteChar: qrterminal.BLACK_WHITE,
		QuietZone:      2,
	})
}

// Wait polls pairing.json until the daemon marks it used (returns the phone
// id), the session expires, or ctx ends.
func Wait(ctx context.Context, path string, poll time.Duration, now func() time.Time) (string, error) {
	if now == nil {
		now = time.Now
	}
	t := time.NewTicker(poll)
	defer t.Stop()
	for {
		s, err := ReadSession(path)
		if err != nil {
			return "", err
		}
		if s.Used {
			return s.PhoneID, nil
		}
		if now().Unix() > s.Exp {
			return "", ErrExpired
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-t.C:
		}
	}
}
