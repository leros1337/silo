// Package broker turns SSH agent sign calls into end-to-end encrypted
// sign_request envelopes and matches the phone's sign_response to the waiting
// caller (PROTOCOL.md §4.1, §4.2).
package broker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/leros1337/silo/agent/internal/ratelimit"
	"github.com/leros1337/silo/agent/internal/store"
	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/proto"
	"github.com/leros1337/silo/proto/go/sshwire"
)

var (
	ErrUnknownKey   = errors.New("silo: key is not held by any paired phone")
	ErrNoPending    = errors.New("silo: no such pending request")
	ErrWrongPeer    = errors.New("silo: response from a different phone than the request went to")
	ErrDenied       = errors.New("silo: request denied on phone")
	ErrPhone        = errors.New("silo: phone reported an error")
	ErrTimeout      = errors.New("silo: phone did not answer in time")
	ErrBadSignature = errors.New("silo: phone returned an invalid signature")
	ErrBadResponse  = errors.New("silo: malformed sign response")
	// ErrTooManyPending: the local cap on concurrent requests is reached.
	ErrTooManyPending = errors.New("silo: too many sign requests waiting for the phone")
	// ErrRateLimited: the per-key request rate is exceeded.
	ErrRateLimited = errors.New("silo: too many sign requests for this key, slow down")
	// ErrNoReplyPath: no live inbox endpoint and no relay, so the phone
	// could not answer.
	ErrNoReplyPath = errors.New("silo: no reply path for the phone (no Tailscale inbox endpoint and no relay configured)")
	// ErrClientDisconnected is the cancel cause used when the SSH client
	// hangs up while its request is pending.
	ErrClientDisconnected = errors.New("silo: client disconnected, request cancelled")
	// ErrPhoneUnpaired fails requests to a phone that unpaired this desktop.
	ErrPhoneUnpaired = errors.New("silo: the phone unpaired this desktop")
)

const (
	// DefaultMaxPending caps concurrent requests waiting for the phone.
	DefaultMaxPending = 8
	// DefaultKeyRatePerMinute caps sign requests per key.
	DefaultKeyRatePerMinute = 30
)

// Phones finds the phone that owns an SSH key.
type Phones interface {
	FindKey(blob []byte) (store.Phone, store.Key, bool)
}

// Pusher wakes the phone with an envelope (relay → APNs in production).
type Pusher interface {
	Push(ctx context.Context, phone store.Phone, env *proto.Envelope) error
}

// PusherFunc adapts a function to Pusher.
type PusherFunc func(ctx context.Context, phone store.Phone, env *proto.Envelope) error

func (f PusherFunc) Push(ctx context.Context, p store.Phone, env *proto.Envelope) error {
	return f(ctx, p, env)
}

// Config wires a Broker.
type Config struct {
	Identity *proto.Identity
	Phones   Phones
	Pusher   Pusher
	// Timeout bounds every request; it is also the plaintext "expires".
	Timeout time.Duration
	Now     func() time.Time
	// Reply returns the current reply instructions for the phone.
	Reply func() msg.Reply
	Log   *slog.Logger
	// MaxPending caps concurrent pending requests (default 8).
	MaxPending int
	// KeyRatePerMinute caps requests per key (default 30; burst is a third of it).
	KeyRatePerMinute int
	// OnEvent, if set, hears each step of every request (desktop
	// notifications). It is called on the signing goroutine and must not block.
	OnEvent func(Event)
}

type pending struct {
	phoneID string
	env     *proto.Envelope       // served at GET /v1/outbox/{id} (fetch path)
	ch      chan msg.SignResponse // buffered(1)
	failed  chan error            // buffered(1): aborted by the desktop
}

// Broker tracks in-flight sign requests.
type Broker struct {
	id      *proto.Identity
	phones  Phones
	pusher  Pusher
	timeout time.Duration
	now     func() time.Time
	reply   func() msg.Reply
	log     *slog.Logger
	onEvent func(Event)

	maxPending int
	keyRate    int // per minute

	mu      sync.Mutex
	pending map[string]*pending
	buckets map[string]*ratelimit.Bucket // per SSH key blob
}

// New creates a Broker.
func New(c Config) *Broker {
	b := &Broker{id: c.Identity, phones: c.Phones, pusher: c.Pusher, timeout: c.Timeout, now: c.Now,
		reply: c.Reply, log: c.Log, pending: map[string]*pending{}, buckets: map[string]*ratelimit.Bucket{},
		maxPending: c.MaxPending, keyRate: c.KeyRatePerMinute, onEvent: c.OnEvent}
	if b.maxPending <= 0 {
		b.maxPending = DefaultMaxPending
	}
	if b.keyRate <= 0 {
		b.keyRate = DefaultKeyRatePerMinute
	}
	if b.timeout <= 0 {
		b.timeout = 60 * time.Second
	}
	if b.now == nil {
		b.now = time.Now
	}
	if b.reply == nil {
		b.reply = func() msg.Reply { return msg.Reply{Endpoints: []string{}} }
	}
	if b.log == nil {
		b.log = slog.New(slog.DiscardHandler)
	}
	return b
}

// Sign asks the phone owning keyBlob to sign data and returns the verified SSH
// signature blob.
func (b *Broker) Sign(ctx context.Context, keyBlob, data []byte, flags uint32, sc *msg.SignContext) ([]byte, error) {
	phone, key, ok := b.phones.FindKey(keyBlob)
	if !ok {
		return nil, ErrUnknownKey
	}
	peer, err := phone.Peer()
	if err != nil {
		return nil, fmt.Errorf("silo: stored phone %s: %w", phone.ID, err)
	}
	now := b.now()
	reply := b.reply()
	if len(reply.Endpoints) == 0 && !reply.Relay {
		b.log.Warn("sign request refused: the phone would have no way to answer", "key", key.Name)
		return nil, ErrNoReplyPath
	}
	if reply.Endpoints == nil {
		reply.Endpoints = []string{}
	}
	pt, err := json.Marshal(msg.SignRequest{Key: keyBlob, Data: data, Flags: flags,
		Expires: now.Add(b.timeout).Unix(), Ctx: sc, Reply: reply})
	if err != nil {
		return nil, err
	}
	id := proto.RandomID()
	env, err := proto.Seal(b.id, peer, proto.KindSignRequest, id, now, pt)
	if err != nil {
		return nil, err
	}

	p := &pending{phoneID: phone.ID, env: env, ch: make(chan msg.SignResponse, 1), failed: make(chan error, 1)}
	if err := b.register(id, p, keyBlob, now); err != nil {
		b.log.Warn("sign request refused", "key", key.Name, "phone", phone.Name, "err", err)
		return nil, err
	}
	defer b.remove(id)

	class := sshwire.Classify(data)
	log := b.log.With("req", id, "phone", phone.Name, "key", key.Name, "fp", sshwire.Fingerprint(keyBlob))
	log.Info("sign request", "kind", class.Kind)
	start := time.Now()

	ev := Event{ID: id, Phone: phone.Name, Key: key.Name, Data: class}
	if sc != nil {
		ev.Process, ev.Action = sc.Process, sc.Action
	}
	sig, kind, err := b.await(ctx, log, start, phone, env, p, keyBlob, data, func() {
		e := ev
		e.Kind = EventSent
		b.emit(e)
	})
	ev.Kind, ev.Err = kind, err
	b.emit(ev)
	return sig, err
}

// await pushes the request, waits for its outcome and names it for Event;
// sent runs once the push succeeded.
func (b *Broker) await(ctx context.Context, log *slog.Logger, start time.Time, phone store.Phone, env *proto.Envelope,
	p *pending, keyBlob, data []byte, sent func()) ([]byte, EventKind, error) {
	ctx, cancel := context.WithTimeout(ctx, b.timeout)
	defer cancel()
	if err := b.pusher.Push(ctx, phone, env); err != nil {
		log.Warn("push failed", "err", err)
		return nil, EventFailed, fmt.Errorf("silo: push to %s: %w", phone.Name, err)
	}
	sent()

	var resp msg.SignResponse
	select {
	case err := <-p.failed:
		log.Info("sign request aborted", "err", err)
		return nil, EventFailed, err
	case resp = <-p.ch:
	case <-ctx.Done():
		cause := context.Cause(ctx)
		switch {
		case errors.Is(cause, ErrClientDisconnected):
			// TODO(v2): tell the phone with a `sign_cancel` envelope so it
			// can withdraw the notification; for now it just expires.
			log.Info("client disconnected, request cancelled", "after", time.Since(start).Round(time.Millisecond))
			return nil, EventCancelled, ErrClientDisconnected
		case errors.Is(ctx.Err(), context.DeadlineExceeded):
			log.Warn("sign request timed out", "after", time.Since(start).Round(time.Millisecond))
			return nil, EventExpired, ErrTimeout
		}
		return nil, EventCancelled, ctx.Err()
	}

	switch resp.Status {
	case msg.StatusApproved:
		if err := sshwire.VerifySignatureBlob(keyBlob, data, resp.Signature); err != nil {
			log.Error("phone returned invalid signature", "err", err)
			return nil, EventFailed, ErrBadSignature
		}
		log.Info("sign approved", "after", time.Since(start).Round(time.Millisecond))
		return resp.Signature, EventApproved, nil
	case msg.StatusDenied:
		log.Info("sign denied")
		return nil, EventDenied, ErrDenied
	case msg.StatusError:
		log.Warn("phone error", "err", resp.Error)
		return nil, EventFailed, fmt.Errorf("%w: %s", ErrPhone, resp.Error)
	default:
		return nil, EventFailed, fmt.Errorf("%w: status %q", ErrBadResponse, resp.Status)
	}
}

// Deliver hands a decrypted sign_response to the waiting request. from is the
// authenticated sender device id.
func (b *Broker) Deliver(from, id string, resp msg.SignResponse) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	p, ok := b.pending[id]
	if !ok {
		return ErrNoPending
	}
	if p.phoneID != from {
		return ErrWrongPeer
	}
	delete(b.pending, id)
	p.ch <- resp // buffered, and we are the only sender (entry removed above)
	return nil
}

// FailPhone aborts every pending request to phoneID with err (the phone
// unpaired this desktop) and reports how many it ended.
func (b *Broker) FailPhone(phoneID string, err error) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := 0
	for id, p := range b.pending {
		if p.phoneID == phoneID {
			delete(b.pending, id)
			p.failed <- err // buffered; the entry is gone so nobody else sends
			n++
		}
	}
	return n
}

// PendingPhones lists the phones that have in-flight requests (each once).
func (b *Broker) PendingPhones() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	seen := map[string]bool{}
	var out []string
	for _, p := range b.pending {
		if !seen[p.phoneID] {
			seen[p.phoneID] = true
			out = append(out, p.phoneID)
		}
	}
	return out
}

// Outbox returns the sealed sign_request of a still-pending request
// (PROTOCOL.md §6.3). The entry goes away with the pending request.
func (b *Broker) Outbox(id string) (*proto.Envelope, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	p, ok := b.pending[id]
	if !ok {
		return nil, false
	}
	return p.env, true
}

// Pending returns the number of in-flight requests.
func (b *Broker) Pending() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.pending)
}

// register adds a pending request, enforcing the concurrency cap and the
// per-key rate (a request refused by the cap does not use up rate).
func (b *Broker) register(id string, p *pending, keyBlob []byte, now time.Time) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.pending) >= b.maxPending {
		return ErrTooManyPending
	}
	k := string(keyBlob)
	bk, ok := b.buckets[k]
	if !ok {
		bk = ratelimit.NewBucket(float64(b.keyRate)/60, float64(max(1, b.keyRate/3)), now)
		b.buckets[k] = bk
	}
	if ok, _ := bk.Allow(now); !ok {
		return ErrRateLimited
	}
	b.pending[id] = p
	return nil
}

func (b *Broker) remove(id string) {
	b.mu.Lock()
	delete(b.pending, id)
	b.mu.Unlock()
}
