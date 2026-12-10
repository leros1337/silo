package relay

import (
	"context"
	"errors"
	"time"

	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/proto"
)

// ErrNoRelays: there is no relay to push through.
var ErrNoRelays = errors.New("relay: no relay configured")

// MoveOn reports whether a failed push (or stash) should be tried at the
// desktop's next relay (PROTOCOL.md §6.8): a connection error, timeout,
// 5xx, 429, 401, 403, 404 or 410 moves on (the phone may not be registered
// there yet, that relay may be down or throttled, or a private relay may not
// list this desktop). Any other 4xx does not (413 switches to the fetch path
// instead).
func MoveOn(err error) bool {
	if err == nil {
		return false
	}
	switch {
	case errors.Is(err, ErrGrantRejected), errors.Is(err, ErrNotRegistered), errors.Is(err, ErrTokenInvalid),
		errors.Is(err, ErrRateLimited), errors.Is(err, ErrUnauthorized):
		return true
	}
	var he *HTTPError
	if errors.As(err, &he) {
		return he.Code >= 500
	}
	if errors.Is(err, ErrTooLarge) || errors.Is(err, ErrRejected) {
		return false
	}
	return true // transport error or timeout
}

// FailoverError is a push that failed at every relay it tried. It reads as,
// and unwraps to, the first relay's error (§6.8); AllFinal looks at all.
type FailoverError struct {
	Errs []error // one per relay tried, in order
	// Complete: every relay was tried (false when the caller's context
	// ended first; the others count as transient failures).
	Complete bool
}

func (e *FailoverError) Error() string { return e.Errs[0].Error() }
func (e *FailoverError) Unwrap() error { return e.Errs[0] }

// Gone reports relay answers meaning the phone or its grant is gone there
// (404 / 403 / 410).
func Gone(err error) bool {
	return errors.Is(err, ErrNotRegistered) || errors.Is(err, ErrGrantRejected) || errors.Is(err, ErrTokenInvalid)
}

// AllFinal reports whether final holds for the answer of every relay a push
// went to (§6.8: a move or tombstone is given up only when every relay
// answered final). For an error that did not come from a failover walk it is
// final(err).
func AllFinal(err error, final func(error) bool) bool {
	if err == nil {
		return false
	}
	var fe *FailoverError
	if !errors.As(err, &fe) {
		return final(err)
	}
	if !fe.Complete {
		return false
	}
	for _, e := range fe.Errs {
		if !final(e) {
			return false
		}
	}
	return true
}

// Failover runs try for relays 0..n-1 in order (§6.8) until one succeeds or
// fails with an answer that is not retried elsewhere (see MoveOn; that answer
// is returned as is). When every relay fails, it returns a *FailoverError
// that reads as the first relay's error. It also stops when ctx ends. The
// index is the relay that answered last.
func Failover(ctx context.Context, n int, try func(ctx context.Context, i int) error) (int, error) {
	if n == 0 {
		return -1, ErrNoRelays
	}
	var errs []error
	for i := range n {
		err := try(ctx, i)
		if err == nil {
			return i, nil
		}
		if !MoveOn(err) {
			return i, err
		}
		errs = append(errs, err)
		if ctx.Err() != nil && i+1 < n {
			return i, &FailoverError{Errs: errs}
		}
	}
	return n - 1, &FailoverError{Errs: errs, Complete: true}
}

// Clients makes one client per relay URL, in order.
func Clients(urls []string, id *proto.Identity, now func() time.Time) []*Client {
	out := make([]*Client, 0, len(urls))
	for _, u := range urls {
		out = append(out, &Client{BaseURL: u, Identity: id, Now: now})
	}
	return out
}

// PushAny pushes env inline through the first relay that takes it (§6.8)
// and returns its index.
func PushAny(ctx context.Context, cs []*Client, phoneID string, grant msg.Grant, env *proto.Envelope) (int, error) {
	return Failover(ctx, len(cs), func(ctx context.Context, i int) error {
		_, err := cs[i].Push(ctx, phoneID, grant, env)
		return err
	})
}
