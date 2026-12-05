package server

import (
	"testing"
	"time"

	"github.com/leros1337/silo/relayd/internal/store"
)

func TestClaimBook(t *testing.T) {
	b := newClaimBook()
	now := time.Unix(1000, 0)
	p := store.Phone{ID: "B", Token: "aa"}
	b.put("n1", p, now)
	if _, ok := b.confirm("B", "wrong", now); ok {
		t.Fatal("wrong nonce accepted")
	}
	if _, ok := b.confirm("C", "n1", now); ok {
		t.Fatal("foreign phone accepted")
	}
	got, ok := b.confirm("B", "n1", now.Add(119*time.Second))
	if !ok || got.Token != "aa" {
		t.Fatal("valid confirm rejected")
	}
	if _, ok := b.confirm("B", "n1", now); ok {
		t.Fatal("nonce reusable")
	}
	b.put("n2", p, now)
	if _, ok := b.confirm("B", "n2", now.Add(120*time.Second)); ok {
		t.Fatal("expired nonce accepted")
	}
	// A newer claim replaces the pending one.
	b.put("n3", p, now)
	b.put("n4", p, now)
	if _, ok := b.confirm("B", "n3", now); ok {
		t.Fatal("superseded nonce accepted")
	}
	b.gc(now.Add(time.Hour))
	if b.len() != 0 {
		t.Fatal("gc kept expired claims")
	}
}
