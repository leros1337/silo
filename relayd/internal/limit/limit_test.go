package limit

import (
	"sync"
	"testing"
	"time"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func newClock() *clock { return &clock{t: time.Unix(1_800_000_000, 0)} }

func TestBurstThenDeny(t *testing.T) {
	c := newClock()
	l := New(Rule{Rate: 120, Per: time.Hour, Burst: 30}, c.now)
	for i := 0; i < 30; i++ {
		if ok, _ := l.Allow("d"); !ok {
			t.Fatalf("request %d denied within burst", i)
		}
	}
	ok, retry := l.Allow("d")
	if ok {
		t.Fatal("request over burst allowed")
	}
	// 120/h = one token every 30 s.
	if retry != 30*time.Second {
		t.Fatalf("retry = %v, want 30s", retry)
	}
}

func TestRefill(t *testing.T) {
	c := newClock()
	l := New(Rule{Rate: 60, Per: time.Minute, Burst: 2}, c.now)
	l.Allow("ip")
	l.Allow("ip")
	if ok, _ := l.Allow("ip"); ok {
		t.Fatal("expected deny")
	}
	c.add(time.Second)
	if ok, _ := l.Allow("ip"); !ok {
		t.Fatal("expected one token after 1s")
	}
	if ok, _ := l.Allow("ip"); ok {
		t.Fatal("expected deny again")
	}
	c.add(time.Hour)
	for i := 0; i < 2; i++ {
		if ok, _ := l.Allow("ip"); !ok {
			t.Fatal("bucket should cap at burst and allow 2")
		}
	}
	if ok, _ := l.Allow("ip"); ok {
		t.Fatal("bucket exceeded burst after long idle")
	}
}

func TestKeysIndependent(t *testing.T) {
	c := newClock()
	l := New(Rule{Rate: 1, Per: time.Hour, Burst: 1}, c.now)
	if ok, _ := l.Allow("a"); !ok {
		t.Fatal("a denied")
	}
	if ok, _ := l.Allow("b"); !ok {
		t.Fatal("b denied by usage of a")
	}
	if ok, _ := l.Allow("a"); ok {
		t.Fatal("a allowed twice")
	}
}

func TestRetryAfterRoundsUpToSecond(t *testing.T) {
	c := newClock()
	l := New(Rule{Rate: 7, Per: 10 * time.Second, Burst: 1}, c.now)
	l.Allow("k")
	_, retry := l.Allow("k")
	if retry != 2*time.Second { // 10/7 s = 1.43 s -> 2 s
		t.Fatalf("retry = %v, want 2s", retry)
	}
}

func TestDisabledRuleAlwaysAllows(t *testing.T) {
	l := New(Rule{}, time.Now)
	for i := 0; i < 1000; i++ {
		if ok, _ := l.Allow("x"); !ok {
			t.Fatal("disabled rule denied")
		}
	}
	if l.Len() != 0 {
		t.Fatal("disabled rule should not track keys")
	}
}

func TestGCDropsFullBuckets(t *testing.T) {
	c := newClock()
	l := New(Rule{Rate: 60, Per: time.Minute, Burst: 5}, c.now)
	l.Allow("a")
	l.Allow("b")
	if l.Len() != 2 {
		t.Fatalf("len = %d", l.Len())
	}
	l.GC()
	if l.Len() != 2 {
		t.Fatal("GC dropped partially used buckets")
	}
	c.add(time.Minute)
	l.GC()
	if l.Len() != 0 {
		t.Fatalf("GC kept %d full buckets", l.Len())
	}
}

func TestConcurrent(t *testing.T) {
	l := New(Rule{Rate: 1, Per: time.Hour, Burst: 50}, time.Now)
	var wg sync.WaitGroup
	var mu sync.Mutex
	allowed := 0
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ok, _ := l.Allow("k"); ok {
				mu.Lock()
				allowed++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if allowed != 50 {
		t.Fatalf("allowed %d, want 50", allowed)
	}
}
