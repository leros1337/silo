package store

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/leros1337/silo/proto/go/msg"
)

func phone(id string, blobs ...string) Phone {
	p := Phone{ID: id, Name: "phone " + id, KEM: []byte{4}, Sig: []byte{4}, Grant: &msg.Grant{V: 1, Phone: id, Desktop: "d", IAT: 1, Sig: make([]byte, 64)},
		PairedAt: time.Unix(1764800000, 0).UTC()}
	for _, b := range blobs {
		p.Keys = append(p.Keys, Key{Name: "key " + b, Blob: []byte(b), Policy: "presence"})
	}
	return p
}

func TestOpenMissingIsEmpty(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "phones.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Phones()) != 0 {
		t.Fatal("expected empty store")
	}
}

func TestPutGetFindRemove(t *testing.T) {
	path := filepath.Join(t.TempDir(), "phones.json")
	s, _ := Open(path)
	if err := s.Put(phone("a", "k1", "k2")); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(phone("b", "k3")); err != nil {
		t.Fatal(err)
	}
	p, k, ok := s.FindKey([]byte("k3"))
	if !ok || p.ID != "b" || k.Name != "key k3" {
		t.Fatalf("FindKey: %v %+v %+v", ok, p, k)
	}
	if _, _, ok := s.FindKey([]byte("nope")); ok {
		t.Fatal("unexpected key")
	}
	// Upsert replaces.
	if err := s.Put(phone("a", "k9")); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Get("a"); len(got.Keys) != 1 || string(got.Keys[0].Blob) != "k9" {
		t.Fatalf("upsert: %+v", got)
	}
	if len(s.Phones()) != 2 {
		t.Fatalf("phones %d", len(s.Phones()))
	}
	if ok, err := s.Remove("a"); !ok || err != nil {
		t.Fatalf("remove: %v %v", ok, err)
	}
	if _, ok := s.Get("a"); ok {
		t.Fatal("still there")
	}
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(path)
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v", st.Mode().Perm())
		}
	}
}

func TestReturnedValuesAreCopies(t *testing.T) {
	s, _ := Open(filepath.Join(t.TempDir(), "phones.json"))
	_ = s.Put(phone("a", "k1"))
	p, _ := s.Get("a")
	p.Keys[0].Name = "mutated"
	q, _ := s.Get("a")
	if q.Keys[0].Name == "mutated" {
		t.Fatal("store leaked internal slice")
	}
}

func TestSecondInstanceSeesWrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "phones.json")
	writer, _ := Open(path)
	reader, _ := Open(path)
	if len(reader.Phones()) != 0 {
		t.Fatal("expected empty")
	}
	_ = writer.Put(phone("a", "k1"))
	if _, ok := reader.Get("a"); !ok {
		t.Fatal("reader did not pick up the change")
	}
	_ = writer.Put(phone("b", "k2"))
	if len(reader.Phones()) != 2 {
		t.Fatal("reader did not pick up second change")
	}
}

func TestCorruptFileIsAnError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "phones.json")
	_ = os.WriteFile(path, []byte("{"), 0o600)
	if _, err := Open(path); err == nil {
		t.Fatal("expected error")
	}
}

func TestConcurrentAccess(t *testing.T) {
	s, _ := Open(filepath.Join(t.TempDir(), "phones.json"))
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(2)
		go func() { defer wg.Done(); _ = s.Put(phone(string(rune('a'+i)), "k")) }()
		go func() { defer wg.Done(); _ = s.Phones(); _, _, _ = s.FindKey([]byte("k")) }()
	}
	wg.Wait()
	if len(s.Phones()) != 8 {
		t.Fatalf("phones %d", len(s.Phones()))
	}
}

func TestGrantRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "phones.json")
	s, _ := Open(path)
	_ = s.Put(phone("a", "k1"))
	reader, _ := Open(path)
	p, _ := reader.Get("a")
	if p.Grant == nil || p.Grant.Phone != "a" || len(p.Grant.Sig) != 64 {
		t.Fatalf("grant lost: %+v", p.Grant)
	}
}

// Records written before relay grants carried the APNs token; the desktop
// must not keep it (PROTOCOL.md §3.4).
func TestMigrationDropsAPNsFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "phones.json")
	old := `{"phones":[{"id":"a","name":"n","kem":"BA","sig":"BA","apns":"deadbeef","apns_env":"production","keys":[],"paired_at":"2026-12-01T00:00:00Z"}]}`
	if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	p, ok := s.Get("a")
	if !ok || p.Name != "n" || p.Grant != nil {
		t.Fatalf("record %+v", p)
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), "apns") || strings.Contains(string(raw), "deadbeef") {
		t.Fatalf("old fields still on disk: %s", raw)
	}
}

// Separate Store instances stand in for the daemon and the CLI.
func TestConcurrentWritersFromSeparateStores(t *testing.T) {
	path := filepath.Join(t.TempDir(), "phones.json")
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, err := Open(path)
			if err != nil {
				t.Error(err)
				return
			}
			if err := s.Put(Phone{ID: fmt.Sprintf("p%02d", i), Name: "x"}); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	s, _ := Open(path)
	if n := len(s.Phones()); n != 16 {
		t.Fatalf("lost updates: %d of 16 phones stored", n)
	}
}
