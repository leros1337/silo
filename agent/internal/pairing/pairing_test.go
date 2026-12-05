package pairing

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/leros1337/silo/agent/internal/msg"
	"github.com/leros1337/silo/agent/internal/proto"
)

var t0 = time.Unix(1764800000, 0)

func newSession(t *testing.T) (string, []byte) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "pairing.json")
	secret, s := NewSession(t0)
	if len(secret) != 32 || s.Exp != t0.Add(TTL).Unix() || s.Used || bytes.Contains(mustJSON(s), secret) {
		t.Fatalf("session %+v", s)
	}
	if err := WriteSession(path, s); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(path)
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v", st.Mode().Perm())
		}
	}
	return path, secret
}

func mustJSON(s Session) []byte { b, _ := json.Marshal(s); return b }

func TestConsumeHappyPathIsSingleUse(t *testing.T) {
	path, secret := newSession(t)
	v := &Verifier{Path: path}
	if v.Status(t0) != nil {
		t.Fatal("should be active")
	}
	committed := 0
	if err := v.Consume(secret, "phone1", t0.Add(time.Minute), func() error { committed++; return nil }); err != nil {
		t.Fatal(err)
	}
	if committed != 1 {
		t.Fatal("commit not called")
	}
	s, err := ReadSession(path)
	if err != nil || !s.Used || s.PhoneID != "phone1" {
		t.Fatalf("after consume %+v %v", s, err)
	}
	if !errors.Is(v.Status(t0), ErrUsed) {
		t.Fatal("used session must not be active")
	}
	if err := v.Consume(secret, "phone2", t0.Add(time.Minute), func() error { committed++; return nil }); !errors.Is(err, ErrUsed) {
		t.Fatalf("reuse: %v", err)
	}
	if committed != 1 {
		t.Fatal("commit ran on reuse")
	}
}

func TestConsumeRejects(t *testing.T) {
	path, secret := newSession(t)
	v := &Verifier{Path: path}
	noop := func() error { return nil }
	wrong := bytes.Clone(secret)
	wrong[0] ^= 1
	if err := v.Consume(wrong, "p", t0, noop); !errors.Is(err, ErrBadSecret) {
		t.Fatalf("wrong secret: %v", err)
	}
	if err := v.Consume(secret[:31], "p", t0, noop); !errors.Is(err, ErrBadSecret) {
		t.Fatalf("short secret: %v", err)
	}
	if err := v.Consume(secret, "p", t0.Add(TTL+time.Second), noop); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired: %v", err)
	}
	if !errors.Is(v.Status(t0.Add(TTL+time.Second)), ErrExpired) {
		t.Fatal("expired session must not be active")
	}
	// Failed commit leaves the session usable.
	if err := v.Consume(secret, "p", t0, func() error { return errors.New("disk full") }); err == nil {
		t.Fatal("commit error must propagate")
	}
	if err := v.Consume(secret, "p", t0, noop); err != nil {
		t.Fatalf("retry after failed commit: %v", err)
	}
	missing := &Verifier{Path: filepath.Join(t.TempDir(), "none.json")}
	if err := missing.Consume(secret, "p", t0, noop); !errors.Is(err, ErrNoSession) {
		t.Fatalf("missing: %v", err)
	}
	if !errors.Is(missing.Status(t0), ErrNoSession) {
		t.Fatal("missing session active")
	}
}

func TestConcurrentConsumeOnlyOneWins(t *testing.T) {
	path, secret := newSession(t)
	v := &Verifier{Path: path}
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if v.Consume(secret, "p", t0, func() error { return nil }) == nil {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("wins = %d", wins.Load())
	}
}

func TestPayloadAndQR(t *testing.T) {
	id, _ := proto.GenerateIdentity()
	secret, s := NewSession(t0)
	p := Payload(id, "mac", "darwin", []string{"http://100.1.2.3:7465"}, "https://relay.example", secret, s.Exp)
	if p.V != 1 || p.ID != id.ID() || proto.DeviceID(p.Sig) != p.ID || !bytes.Equal(p.Secret, secret) {
		t.Fatalf("payload %+v", p)
	}
	u, err := p.URL()
	if err != nil {
		t.Fatal(err)
	}
	back, err := msg.ParsePairURL(u)
	if err != nil || back.ID != p.ID {
		t.Fatalf("parse back: %v", err)
	}
	var buf bytes.Buffer
	RenderQR(&buf, u)
	if buf.Len() < 100 || !strings.Contains(buf.String(), "\n") {
		t.Fatalf("qr output too small: %q", buf.String())
	}
}

func TestWait(t *testing.T) {
	path, secret := newSession(t)
	now := t0
	var mu sync.Mutex
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	go func() {
		time.Sleep(30 * time.Millisecond)
		_ = (&Verifier{Path: path}).Consume(secret, "phoneX", t0, func() error { return nil })
	}()
	id, err := Wait(context.Background(), path, 5*time.Millisecond, clock)
	if err != nil || id != "phoneX" {
		t.Fatalf("wait: %q %v", id, err)
	}

	path2, _ := newSession(t)
	mu.Lock()
	now = t0.Add(TTL + time.Second)
	mu.Unlock()
	if _, err := Wait(context.Background(), path2, time.Millisecond, clock); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired wait: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	path3, _ := newSession(t)
	if _, err := Wait(ctx, path3, time.Millisecond, func() time.Time { return t0 }); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel: %v", err)
	}
}
