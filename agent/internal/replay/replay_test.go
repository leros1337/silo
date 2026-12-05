package replay

import (
	"sync"
	"testing"
	"time"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

func TestFirstSeenThenReplay(t *testing.T) {
	c := &clock{t: time.Unix(1764800000, 0)}
	r := New(10*time.Minute, c.now)
	if !r.Check("phone", "sign_response", "id1") {
		t.Fatal("first sighting must be fresh")
	}
	if r.Check("phone", "sign_response", "id1") {
		t.Fatal("second sighting must be a replay")
	}
	// Different kind / sender / id are independent.
	if !r.Check("phone", "phone_update", "id1") || !r.Check("other", "sign_response", "id1") || !r.Check("phone", "sign_response", "id2") {
		t.Fatal("tuple components must all matter")
	}
}

func TestExpiresAfterTTL(t *testing.T) {
	c := &clock{t: time.Unix(1764800000, 0)}
	r := New(10*time.Minute, c.now)
	r.Check("p", "k", "i")
	c.add(9*time.Minute + 59*time.Second)
	if r.Check("p", "k", "i") {
		t.Fatal("still within TTL")
	}
	c.add(10*time.Minute + time.Second)
	if !r.Check("p", "k", "i") {
		t.Fatal("entry should have expired")
	}
}

func TestPrunesOldEntries(t *testing.T) {
	c := &clock{t: time.Unix(1764800000, 0)}
	r := New(time.Minute, c.now)
	for i := range 100 {
		r.Check("p", "k", string(rune(i)))
	}
	c.add(2 * time.Minute)
	r.Check("p", "k", "new")
	if n := r.Len(); n != 1 {
		t.Fatalf("expected pruning, len=%d", n)
	}
}

func TestConcurrent(t *testing.T) {
	r := New(time.Minute, time.Now)
	var wg sync.WaitGroup
	fresh := make(chan bool, 64)
	for range 64 {
		wg.Add(1)
		go func() { defer wg.Done(); fresh <- r.Check("p", "k", "same") }()
	}
	wg.Wait()
	close(fresh)
	n := 0
	for f := range fresh {
		if f {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("exactly one goroutine must win, got %d", n)
	}
}
