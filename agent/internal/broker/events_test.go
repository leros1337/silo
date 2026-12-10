package broker

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/leros1337/silo/agent/internal/testphone"
	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/sshwire"
)

// recorder collects the events a Broker reports.
type recorder struct {
	mu     sync.Mutex
	events []Event
}

func (r *recorder) on(e Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
}

func (r *recorder) kinds() []EventKind {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []EventKind
	for _, e := range r.events {
		out = append(out, e.Kind)
	}
	return out
}

func withRecorder(f *fixture) *recorder {
	r := &recorder{}
	f.broker.onEvent = r.on
	return r
}

// Each request reports "sent" once the phone was woken, then exactly one
// outcome, all with the same id and the request's details.
func TestEventsForEachOutcome(t *testing.T) {
	cases := []struct {
		dec  testphone.Decision
		want EventKind
		err  error
	}{
		{testphone.Approve, EventApproved, nil},
		{testphone.Deny, EventDenied, ErrDenied},
		{testphone.Ignore, EventExpired, ErrTimeout},
		{testphone.Fail, EventFailed, ErrPhone},
		{testphone.BadSignature, EventFailed, ErrBadSignature},
	}
	for _, c := range cases {
		f := newFixture(t, 300*time.Millisecond)
		r := withRecorder(f)
		f.phone.Decide = func(msg.SignRequest) testphone.Decision { return c.dec }
		sc := &msg.SignContext{Process: &msg.Process{PID: 7, Name: "ssh"}}
		_, err := f.broker.Sign(context.Background(), f.phone.KeyBlob(), []byte("x"), 0, sc)
		if c.err == nil && err != nil || c.err != nil && !errors.Is(err, c.err) {
			t.Fatalf("%s: err %v", c.want, err)
		}
		if got := r.kinds(); !slices.Equal(got, []EventKind{EventSent, c.want}) {
			t.Fatalf("%s: events %v", c.want, got)
		}
		sent, end := r.events[0], r.events[1]
		if sent.ID == "" || sent.ID != end.ID || sent.Phone != "phone" || sent.Key == "" ||
			sent.Process == nil || sent.Process.Name != "ssh" || sent.Data.Kind != sshwire.KindUnknown {
			t.Fatalf("%s: sent %+v", c.want, sent)
		}
		if (end.Err != nil) != (c.err != nil) {
			t.Fatalf("%s: outcome err %v", c.want, end.Err)
		}
	}
}

// A client that hangs up cancels the request; a push that fails never
// reached the phone, so there is no "sent".
func TestEventsCancelAndPushFailure(t *testing.T) {
	f := newFixture(t, 10*time.Second)
	r := withRecorder(f)
	f.phone.Decide = func(msg.SignRequest) testphone.Decision { return testphone.Ignore }
	ctx, cancel := context.WithCancelCause(context.Background())
	go func() { time.Sleep(50 * time.Millisecond); cancel(ErrClientDisconnected) }()
	if _, err := f.broker.Sign(ctx, f.phone.KeyBlob(), []byte("x"), 0, nil); !errors.Is(err, ErrClientDisconnected) {
		t.Fatalf("cancel: %v", err)
	}
	if got := r.kinds(); !slices.Equal(got, []EventKind{EventSent, EventCancelled}) {
		t.Fatalf("cancel events %v", got)
	}

	f = newFixture(t, time.Second)
	r = withRecorder(f)
	f.pushErr = errors.New("relay down")
	if _, err := f.broker.Sign(context.Background(), f.phone.KeyBlob(), []byte("x"), 0, nil); err == nil {
		t.Fatal("push error not returned")
	}
	if got := r.kinds(); !slices.Equal(got, []EventKind{EventFailed}) || r.events[0].Err == nil {
		t.Fatalf("push failure events %+v", r.events)
	}
}

// Requests refused before anything is sent (unknown key) report nothing.
func TestNoEventsForUnknownKey(t *testing.T) {
	f := newFixture(t, time.Second)
	r := withRecorder(f)
	if _, err := f.broker.Sign(context.Background(), []byte("nope"), []byte("x"), 0, nil); !errors.Is(err, ErrUnknownKey) {
		t.Fatal(err)
	}
	if got := r.kinds(); len(got) != 0 {
		t.Fatalf("events %v", got)
	}
}

// Config.OnEvent is wired through New.
func TestOnEventConfig(t *testing.T) {
	var got []EventKind
	b := New(Config{OnEvent: func(e Event) { got = append(got, e.Kind) }})
	b.emit(Event{Kind: EventSent})
	if !slices.Equal(got, []EventKind{EventSent}) {
		t.Fatalf("%v", got)
	}
}
