package relay

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestFailoverMovesOn: §6.8 — connection error, timeout, 5xx, 429, 401, 403,
// 404 and 410 move on to the next relay; 2xx stops; any other 4xx stops.
func TestFailoverMovesOn(t *testing.T) {
	moveOn := map[string]error{
		"connection": fmt.Errorf("relay: %w", errors.New("dial tcp: connection refused")),
		"timeout":    fmt.Errorf("relay: %w", context.DeadlineExceeded),
		"502":        &HTTPError{Op: "push", Code: 502},
		"503":        &HTTPError{Op: "push", Code: 503},
		"429":        &RateLimitError{},
		"403":        ErrGrantRejected,
		"404":        ErrNotRegistered,
		"410":        ErrTokenInvalid,
		"401":        ErrUnauthorized, // a private relay that does not list this desktop
		"wrapped":    fmt.Errorf("stash: %w", &HTTPError{Op: "stash", Code: 500}),
	}
	for name, err := range moveOn {
		if !MoveOn(err) {
			t.Errorf("%s: %v should move on to the next relay", name, err)
		}
	}
	stop := map[string]error{
		"ok":  nil,
		"400": &HTTPError{Op: "push", Code: 400},
		"413": ErrTooLarge,
		"409": &HTTPError{Op: "push", Code: 409},
	}
	for name, err := range stop {
		if MoveOn(err) {
			t.Errorf("%s: %v must not move on", name, err)
		}
	}
	if !errors.Is(&HTTPError{Code: 502}, ErrRejected) {
		t.Fatal("HTTPError must stay an ErrRejected")
	}
}

func TestFailoverOrderAndFirstError(t *testing.T) {
	errA := &HTTPError{Op: "push", Code: 503}
	errB := ErrNotRegistered
	var tried []int
	i, err := Failover(context.Background(), 3, func(_ context.Context, i int) error {
		tried = append(tried, i)
		return []error{errA, errB, nil}[i]
	})
	if err != nil || i != 2 || fmt.Sprint(tried) != "[0 1 2]" {
		t.Fatalf("i=%d err=%v tried=%v", i, err, tried)
	}
	// Every relay fails: the first relay's error.
	tried = nil
	_, err = Failover(context.Background(), 2, func(_ context.Context, i int) error {
		tried = append(tried, i)
		return []error{errA, errB}[i]
	})
	if !errors.Is(err, errA) || err.Error() != errA.Error() || len(tried) != 2 {
		t.Fatalf("err=%v tried=%v", err, tried)
	}
	// A final answer (400) stops at once with that answer.
	tried = nil
	bad := &HTTPError{Op: "push", Code: 400}
	_, err = Failover(context.Background(), 3, func(_ context.Context, i int) error {
		tried = append(tried, i)
		return []error{errA, bad, nil}[i]
	})
	if err != bad || len(tried) != 2 {
		t.Fatalf("err=%v tried=%v", err, tried)
	}
	// No relays at all.
	if _, err := Failover(context.Background(), 0, func(context.Context, int) error { return nil }); err == nil {
		t.Fatal("no relay must be an error")
	}
	// The caller's context ending stops the walk.
	ctx, cancel := context.WithCancel(context.Background())
	tried = nil
	_, err = Failover(ctx, 3, func(_ context.Context, i int) error {
		tried = append(tried, i)
		cancel()
		return fmt.Errorf("relay: %w", context.Canceled)
	})
	if len(tried) != 1 || err == nil {
		t.Fatalf("err=%v tried=%v", err, tried)
	}
}

// statusRelay answers every POST /v1/push with code and counts the calls.
func statusRelay(t *testing.T, code int) (*httptest.Server, func() int) {
	t.Helper()
	var mu sync.Mutex
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		n++
		mu.Unlock()
		w.WriteHeader(code)
		_, _ = w.Write([]byte(`{"apns_id":"x","error":"e"}`))
	}))
	t.Cleanup(srv.Close)
	return srv, func() int { mu.Lock(); defer mu.Unlock(); return n }
}

func TestPushAnyFailsOverToTheBackup(t *testing.T) {
	down := httptest.NewServer(http.NotFoundHandler())
	down.Close() // connection refused
	notReg, nNotReg := statusRelay(t, http.StatusNotFound)
	ok, nOK := statusRelay(t, http.StatusOK)
	id := mustID(t)
	phone, grant := testGrant(t, id)
	cs := Clients([]string{down.URL, notReg.URL, ok.URL}, id, fixedNow)
	i, err := PushAny(context.Background(), cs, phone.ID(), grant, testEnvelope(t))
	if err != nil || i != 2 || nNotReg() != 1 || nOK() != 1 {
		t.Fatalf("i=%d err=%v", i, err)
	}
	// 400 at the primary is not retried elsewhere.
	bad, _ := statusRelay(t, http.StatusBadRequest)
	ok2, nOK2 := statusRelay(t, http.StatusOK)
	_, err = PushAny(context.Background(), Clients([]string{bad.URL, ok2.URL}, id, fixedNow), phone.ID(), grant, testEnvelope(t))
	if err == nil || nOK2() != 0 {
		t.Fatalf("400 retried elsewhere: %v", err)
	}
}

func TestClientsKeepOrder(t *testing.T) {
	id := mustID(t)
	cs := Clients([]string{"https://a.example", "https://b.example"}, id, nil)
	if len(cs) != 2 || cs[0].BaseURL != "https://a.example" || cs[1].BaseURL != "https://b.example" || cs[0].Identity != id {
		t.Fatalf("%+v", cs)
	}
	if cs[0].http().Timeout <= 0 || cs[0].http().Timeout > 15*time.Second {
		t.Fatal("a push to a hung relay must time out so the next one gets its turn")
	}
}

// Stash answers map like push answers (§6.8), so a stash refused by a private
// primary (401) or failing there moves on to the next relay.
func TestStashStatusesMoveOnLikePush(t *testing.T) {
	for code, moveOn := range map[int]bool{401: true, 403: true, 404: true, 410: true, 429: true, 500: true, 503: true, 400: false, 413: false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(code) }))
		c, _ := newClient(t, srv.URL)
		err := c.Stash(context.Background(), testEnvelope(t))
		srv.Close()
		if err == nil || MoveOn(err) != moveOn {
			t.Errorf("stash %d: %v (move on %v, want %v)", code, err, MoveOn(err), moveOn)
		}
		if !strings.Contains(err.Error(), "stash") {
			t.Errorf("stash %d: error should say it was the stash: %v", code, err)
		}
	}
}

// §6.8: a move or tombstone is given up only when every relay answered final;
// the error itself still reads as the first relay's.
func TestAllFinalConsidersEveryRelay(t *testing.T) {
	walk := func(ctx context.Context, errs ...error) error {
		_, err := Failover(ctx, len(errs), func(_ context.Context, i int) error { return errs[i] })
		return err
	}
	transient := &HTTPError{Op: "push", Code: 503}
	err := walk(context.Background(), ErrNotRegistered, transient)
	if !errors.Is(err, ErrNotRegistered) || err.Error() != ErrNotRegistered.Error() {
		t.Fatalf("the error should read as the first relay's: %v", err)
	}
	if AllFinal(err, Gone) {
		t.Fatal("404 then 503: the second relay may take it later")
	}
	if !AllFinal(walk(context.Background(), ErrNotRegistered, ErrGrantRejected, ErrTokenInvalid), Gone) {
		t.Fatal("404, 403, 410: every relay answered final")
	}
	if !AllFinal(walk(context.Background(), ErrNotRegistered), Gone) || AllFinal(walk(context.Background(), transient), Gone) {
		t.Fatal("one relay")
	}
	// The walk stopped early because the caller's context ended: the
	// relays not tried count as transient.
	ctx, cancel := context.WithCancel(context.Background())
	_, err = Failover(ctx, 2, func(_ context.Context, i int) error { cancel(); return ErrNotRegistered })
	if AllFinal(err, Gone) {
		t.Fatal("the second relay was never asked")
	}
	if AllFinal(nil, Gone) || !AllFinal(ErrTokenInvalid, Gone) {
		t.Fatal("plain errors")
	}
}
