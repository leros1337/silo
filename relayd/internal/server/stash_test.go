package server

import (
	"fmt"
	"testing"
	"time"
)

func TestStashPutGetNotDeletedOnRead(t *testing.T) {
	s := newStash(1 << 20)
	now := time.Unix(1000, 0)
	if !s.put("d", "a", []byte("A"), now) {
		t.Fatal("put failed")
	}
	for i := 0; i < 3; i++ {
		b, ok := s.get("d", "a", now)
		if !ok || string(b) != "A" {
			t.Fatalf("read %d: %q %v", i, b, ok)
		}
	}
	if _, ok := s.get("other", "a", now); ok {
		t.Fatal("entry visible under another desktop")
	}
}

func TestStashTTL(t *testing.T) {
	s := newStash(1 << 20)
	now := time.Unix(1000, 0)
	s.put("d", "a", []byte("A"), now)
	if _, ok := s.get("d", "a", now.Add(119*time.Second)); !ok {
		t.Fatal("expired early")
	}
	if _, ok := s.get("d", "a", now.Add(120*time.Second)); ok {
		t.Fatal("alive at 120s")
	}
}

func TestStashEvictsOldest(t *testing.T) {
	s := newStash(1 << 20)
	now := time.Unix(1000, 0)
	for i := 0; i < 17; i++ {
		s.put("d", fmt.Sprint(i), []byte("x"), now.Add(time.Duration(i)*time.Millisecond))
	}
	if _, ok := s.get("d", "0", now); ok {
		t.Fatal("oldest not evicted")
	}
	for i := 1; i < 17; i++ {
		if _, ok := s.get("d", fmt.Sprint(i), now); !ok {
			t.Fatalf("entry %d evicted", i)
		}
	}
}

func TestStashReplaceSameID(t *testing.T) {
	s := newStash(1 << 20)
	now := time.Unix(1000, 0)
	for i := 0; i < 16; i++ {
		s.put("d", fmt.Sprint(i), []byte("x"), now)
	}
	s.put("d", "5", []byte("new"), now) // replacing does not evict others
	if b, _ := s.get("d", "5", now); string(b) != "new" {
		t.Fatalf("got %q", b)
	}
	if _, ok := s.get("d", "0", now); !ok {
		t.Fatal("replacement evicted the oldest entry")
	}
}

func TestStashGlobalByteCap(t *testing.T) {
	s := newStash(10)
	now := time.Unix(1000, 0)
	if !s.put("d1", "a", []byte("123456"), now) {
		t.Fatal("first put refused")
	}
	if s.put("d2", "b", []byte("123456"), now) {
		t.Fatal("put over global cap accepted")
	}
	s.gc(now.Add(time.Hour))
	if !s.put("d2", "b", []byte("123456"), now.Add(time.Hour)) {
		t.Fatal("cap not released after expiry")
	}
}
