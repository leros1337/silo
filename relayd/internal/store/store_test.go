package store

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

var t0 = time.Unix(1_800_000_000, 0).UTC()

func impls(t *testing.T) map[string]func(t *testing.T) Store {
	return map[string]func(t *testing.T) Store{
		"memory": func(t *testing.T) Store { return NewMemory() },
		"bolt": func(t *testing.T) Store {
			s, err := OpenBolt(filepath.Join(t.TempDir(), "relayd.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = s.Close() })
			return s
		},
	}
}

func phone(id, token string, at time.Time) Phone {
	return Phone{ID: id, SigPub: []byte("pub-" + id), Token: token, Env: "production", Topic: "com.leros1337.silo", Updated: at}
}

func forEach(t *testing.T, fn func(t *testing.T, s Store)) {
	for name, mk := range impls(t) {
		t.Run(name, func(t *testing.T) { fn(t, mk(t)) })
	}
}

func TestRegisterAndGet(t *testing.T) {
	forEach(t, func(t *testing.T, s Store) {
		if _, err := s.Phone("p1"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("missing phone: err = %v", err)
		}
		got, err := s.Register(phone("p1", "aa", t0))
		if err != nil {
			t.Fatal(err)
		}
		if !got.Created.Equal(t0) || !got.Updated.Equal(t0) {
			t.Fatalf("timestamps: %+v", got)
		}
		p, err := s.Phone("p1")
		if err != nil {
			t.Fatal(err)
		}
		if p.Token != "aa" || p.Env != "production" || p.Topic != "com.leros1337.silo" || !bytes.Equal(p.SigPub, []byte("pub-p1")) {
			t.Fatalf("stored %+v", p)
		}
	})
}

func TestRefreshKeepsCreatedAndMovesToken(t *testing.T) {
	forEach(t, func(t *testing.T, s Store) {
		if _, err := s.Register(phone("p1", "aa", t0)); err != nil {
			t.Fatal(err)
		}
		later := t0.Add(time.Hour)
		p2 := phone("p1", "bb", later)
		p2.Env = "development"
		got, err := s.Register(p2)
		if err != nil {
			t.Fatal(err)
		}
		if !got.Created.Equal(t0) || !got.Updated.Equal(later) || got.Token != "bb" || got.Env != "development" {
			t.Fatalf("refresh: %+v", got)
		}
		// The old token is free again.
		if _, err := s.Register(phone("p2", "aa", later)); err != nil {
			t.Fatalf("old token not released: %v", err)
		}
	})
}

func TestTokenUniqueness(t *testing.T) {
	forEach(t, func(t *testing.T, s Store) {
		if _, err := s.Register(phone("p1", "aa", t0)); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Register(phone("p2", "aa", t0)); !errors.Is(err, ErrTokenTaken) {
			t.Fatalf("err = %v, want ErrTokenTaken", err)
		}
		if _, err := s.Phone("p2"); !errors.Is(err, ErrNotFound) {
			t.Fatal("rejected registration was stored")
		}
		// Same phone, same token: fine.
		if _, err := s.Register(phone("p1", "aa", t0.Add(time.Minute))); err != nil {
			t.Fatal(err)
		}
	})
}

func TestTOFUKey(t *testing.T) {
	forEach(t, func(t *testing.T, s Store) {
		if _, err := s.Register(phone("p1", "aa", t0)); err != nil {
			t.Fatal(err)
		}
		p := phone("p1", "aa", t0)
		p.SigPub = []byte("someone else")
		if _, err := s.Register(p); !errors.Is(err, ErrKeyMismatch) {
			t.Fatalf("err = %v, want ErrKeyMismatch", err)
		}
	})
}

func TestDeletePhoneRemovesEverything(t *testing.T) {
	forEach(t, func(t *testing.T, s Store) {
		if _, err := s.Register(phone("p1", "aa", t0)); err != nil {
			t.Fatal(err)
		}
		if err := s.Revoke("p1", "d1", 100, t0); err != nil {
			t.Fatal(err)
		}
		if err := s.DeletePhone("p1"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Phone("p1"); !errors.Is(err, ErrNotFound) {
			t.Fatal("phone survived delete")
		}
		if b, _ := s.RevokedBefore("p1", "d1"); b != 0 {
			t.Fatal("revocation survived delete")
		}
		if _, err := s.Register(phone("p2", "aa", t0)); err != nil {
			t.Fatalf("token not released: %v", err)
		}
		if err := s.DeletePhone("nope"); err != nil {
			t.Fatalf("delete of unknown phone: %v", err)
		}
	})
}

func TestDeletePhoneIfToken(t *testing.T) {
	forEach(t, func(t *testing.T, s Store) {
		if _, err := s.Register(phone("p1", "aa", t0)); err != nil {
			t.Fatal(err)
		}
		ok, err := s.DeletePhoneIfToken("p1", "stale")
		if err != nil || ok {
			t.Fatalf("deleted with stale token: %v %v", ok, err)
		}
		ok, err = s.DeletePhoneIfToken("p1", "aa")
		if err != nil || !ok {
			t.Fatalf("not deleted: %v %v", ok, err)
		}
		if _, err := s.Phone("p1"); !errors.Is(err, ErrNotFound) {
			t.Fatal("phone survived")
		}
		if _, err := s.Register(phone("p2", "aa", t0)); err != nil {
			t.Fatalf("token not released: %v", err)
		}
	})
}

func TestRevokeKeepsMaximum(t *testing.T) {
	forEach(t, func(t *testing.T, s Store) {
		if b, err := s.RevokedBefore("p1", "d1"); err != nil || b != 0 {
			t.Fatalf("empty: %d %v", b, err)
		}
		_ = s.Revoke("p1", "d1", 200, t0)
		_ = s.Revoke("p1", "d1", 100, t0)
		_ = s.Revoke("p1", "d2", 50, t0)
		if b, _ := s.RevokedBefore("p1", "d1"); b != 200 {
			t.Fatalf("d1 before = %d, want 200", b)
		}
		if b, _ := s.RevokedBefore("p1", "d2"); b != 50 {
			t.Fatalf("d2 before = %d", b)
		}
		if b, _ := s.RevokedBefore("p2", "d1"); b != 0 {
			t.Fatal("revocation leaked to another phone")
		}
	})
}

func TestSweep(t *testing.T) {
	forEach(t, func(t *testing.T, s Store) {
		old := t0
		fresh := t0.Add(200 * 24 * time.Hour)
		_, _ = s.Register(phone("old", "aa", old))
		_, _ = s.Register(phone("fresh", "bb", fresh))
		_ = s.Revoke("fresh", "d", 10, old)  // registered phone: kept
		_ = s.Revoke("orphan", "d", 10, old) // no registration, stale: swept
		_ = s.Revoke("orphan2", "d", 10, fresh)
		cutoff := fresh.Add(-180 * 24 * time.Hour)
		n, err := s.Sweep(cutoff)
		if err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Fatalf("swept %d registrations, want 1", n)
		}
		if _, err := s.Phone("old"); !errors.Is(err, ErrNotFound) {
			t.Fatal("stale registration kept")
		}
		if _, err := s.Phone("fresh"); err != nil {
			t.Fatal("fresh registration swept")
		}
		if _, err := s.Register(phone("x", "aa", fresh)); err != nil {
			t.Fatal("swept token not released")
		}
		if b, _ := s.RevokedBefore("fresh", "d"); b != 10 {
			t.Fatal("revocation of registered phone swept")
		}
		if b, _ := s.RevokedBefore("orphan", "d"); b != 0 {
			t.Fatal("stale orphan revocation kept")
		}
		if b, _ := s.RevokedBefore("orphan2", "d"); b != 10 {
			t.Fatal("recent orphan revocation swept")
		}
	})
}

func TestBoltPersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "relayd.db")
	s, err := OpenBolt(path)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = s.Register(phone("p1", "aa", t0))
	_ = s.Revoke("p1", "d1", 7, t0)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = OpenBolt(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if p, err := s.Phone("p1"); err != nil || p.Token != "aa" {
		t.Fatalf("after reopen: %+v %v", p, err)
	}
	if b, _ := s.RevokedBefore("p1", "d1"); b != 7 {
		t.Fatal("revocation lost")
	}
	if _, err := s.Register(phone("p2", "aa", t0)); !errors.Is(err, ErrTokenTaken) {
		t.Fatal("token index lost")
	}
}

func TestTakeToken(t *testing.T) {
	forEach(t, func(t *testing.T, s Store) {
		if _, err := s.Register(phone("old", "aa", t0)); err != nil {
			t.Fatal(err)
		}
		_ = s.Revoke("old", "d1", 100, t0)
		later := t0.Add(time.Hour)
		got, err := s.TakeToken(phone("new", "aa", later))
		if err != nil {
			t.Fatal(err)
		}
		if got.ID != "new" || got.Token != "aa" || !got.Created.Equal(later) {
			t.Fatalf("took %+v", got)
		}
		if _, err := s.Phone("old"); !errors.Is(err, ErrNotFound) {
			t.Fatal("old holder survived")
		}
		if b, _ := s.RevokedBefore("old", "d1"); b != 0 {
			t.Fatal("old holder revocations survived")
		}
		if _, err := s.Register(phone("third", "aa", later)); !errors.Is(err, ErrTokenTaken) {
			t.Fatal("token not moved to new holder")
		}
		// Taking a free token, or one already held, just registers.
		if _, err := s.TakeToken(phone("new", "bb", later)); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Register(phone("third", "aa", later)); err != nil {
			t.Fatalf("previous token of new not released: %v", err)
		}
		p := phone("new", "cc", later)
		p.SigPub = []byte("other key")
		if _, err := s.TakeToken(p); !errors.Is(err, ErrKeyMismatch) {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestTokenOwner(t *testing.T) {
	forEach(t, func(t *testing.T, s Store) {
		if id, err := s.TokenOwner("aa"); err != nil || id != "" {
			t.Fatalf("free token: %q %v", id, err)
		}
		_, _ = s.Register(phone("p1", "aa", t0))
		if id, _ := s.TokenOwner("aa"); id != "p1" {
			t.Fatalf("owner %q", id)
		}
		_, _ = s.Register(phone("p1", "bb", t0))
		if id, _ := s.TokenOwner("aa"); id != "" {
			t.Fatalf("released token still owned by %q", id)
		}
	})
}

func TestRevocationsSurviveTokenGoneUntilTTLAfterLastRefresh(t *testing.T) {
	forEach(t, func(t *testing.T, s Store) {
		_, _ = s.Register(phone("p1", "aa", t0))
		_ = s.Revoke("p1", "d1", 100, t0)
		refresh := t0.Add(100 * 24 * time.Hour)
		_, _ = s.Register(phone("p1", "aa", refresh))
		if ok, _ := s.DeletePhoneIfToken("p1", "aa"); !ok {
			t.Fatal("not deleted")
		}
		if b, _ := s.RevokedBefore("p1", "d1"); b != 100 {
			t.Fatal("revocation lost on 410 deletion")
		}
		// 180 days after the revocation, but not after the last refresh.
		if _, err := s.Sweep(t0.Add(181 * 24 * time.Hour).Add(-180 * 24 * time.Hour)); err != nil {
			t.Fatal(err)
		}
		if b, _ := s.RevokedBefore("p1", "d1"); b != 100 {
			t.Fatal("revocation swept before 180 days after the last refresh")
		}
		_, _ = s.Sweep(refresh.Add(time.Hour))
		if b, _ := s.RevokedBefore("p1", "d1"); b != 0 {
			t.Fatal("revocation kept past 180 days after the last refresh")
		}
	})
}
