package notify

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/leros1337/silo/agent/internal/broker"
)

type fakePoster struct {
	mu    sync.Mutex
	got   []Message
	block chan struct{}
	err   error
}

func (f *fakePoster) Post(m Message) error {
	if f.block != nil {
		<-f.block
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.got = append(f.got, m)
	return f.err
}

func (f *fakePoster) titles() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, m := range f.got {
		out = append(out, m.Title)
	}
	return out
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// Events are posted in order, off the caller's goroutine.
func TestNotifierPostsInOrder(t *testing.T) {
	p := &fakePoster{}
	n := New(p, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go n.Run(ctx)
	n.Event(login(broker.EventSent))
	n.Event(login(broker.EventApproved))
	waitFor(t, func() bool { return len(p.titles()) == 2 })
	if got := p.titles(); !slices.Equal(got, []string{"Approve on iPhone", "Signed request from ssh"}) {
		t.Fatalf("%v", got)
	}
}

// A stuck poster never blocks signing: Event drops what doesn't fit.
func TestNotifierNeverBlocks(t *testing.T) {
	p := &fakePoster{block: make(chan struct{})}
	n := New(p, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go n.Run(ctx)
	done := make(chan struct{})
	go func() {
		for range queueSize * 3 {
			n.Event(login(broker.EventSent))
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Event blocked")
	}
	close(p.block)
}

// Post errors are logged, not fatal; a nil notifier is a no-op.
func TestNotifierErrorsAndNil(t *testing.T) {
	p := &fakePoster{err: errors.New("no notification service")}
	n := New(p, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go n.Run(ctx)
	n.Event(login(broker.EventSent))
	n.Event(login(broker.EventDenied))
	waitFor(t, func() bool { return len(p.titles()) == 2 })
	var none *Notifier
	none.Event(login(broker.EventSent)) // must not panic
}
