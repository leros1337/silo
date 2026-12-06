package broker

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/leros1337/silo/agent/internal/store"
	"github.com/leros1337/silo/agent/internal/testphone"
	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/proto"
	"github.com/leros1337/silo/proto/go/sshwire"
)

type fixture struct {
	desktop *proto.Identity
	phone   *testphone.Phone
	store   *store.Store
	broker  *Broker
	now     time.Time

	mu       sync.Mutex
	lastReq  msg.SignRequest
	pushErr  error
	pushes   int
	delivErr error
}

func newFixture(t *testing.T, timeout time.Duration) *fixture {
	t.Helper()
	f := &fixture{now: time.Unix(1764800000, 0)}
	f.desktop, _ = proto.GenerateIdentity()
	var err error
	if f.phone, err = testphone.New("phone"); err != nil {
		t.Fatal(err)
	}
	f.phone.Now = func() time.Time { return f.now }
	pl := msg.PairPayload{V: 1, ID: f.desktop.ID(), KEM: f.desktop.KEMPublic(), Sig: f.desktop.SigPublic(), Exp: f.now.Unix() + 60}
	if _, err := f.phone.PairConfirm(pl); err != nil {
		t.Fatal(err)
	}
	f.phone.ConfirmDesktop(f.desktop.ID())
	f.store, _ = store.Open(filepath.Join(t.TempDir(), "phones.json"))
	var keys []store.Key
	for _, k := range f.phone.KeyInfos() {
		keys = append(keys, store.Key{Name: k.Name, Blob: k.Blob, Policy: k.Policy})
	}
	_ = f.store.Put(store.Phone{ID: f.phone.ID(), Name: "phone", KEM: f.phone.Identity.KEMPublic(),
		Sig: f.phone.Identity.SigPublic(), Keys: keys})

	f.broker = New(Config{
		Identity: f.desktop,
		Phones:   f.store,
		Pusher:   PusherFunc(f.push),
		Timeout:  timeout,
		Now:      func() time.Time { return f.now },
		Reply:    func() msg.Reply { return msg.Reply{Endpoints: []string{"http://100.1.2.3:7465"}, Relay: true} },
	})
	return f
}

// push plays the phone: open request, decide, and deliver the decrypted
// response back to the broker (as the inbox would) on another goroutine.
func (f *fixture) push(_ context.Context, p store.Phone, env *proto.Envelope) error {
	f.mu.Lock()
	f.pushes++
	err := f.pushErr
	f.mu.Unlock()
	if err != nil {
		return err
	}
	if p.ID != f.phone.ID() {
		return errors.New("wrong phone record")
	}
	resp, req, err := f.phone.HandleSignRequest(env)
	if err != nil {
		return err
	}
	f.mu.Lock()
	f.lastReq = req
	f.mu.Unlock()
	if resp == nil {
		return nil
	}
	go func() {
		pt, err := proto.Open(f.desktop, f.phone.Identity.Peer(), resp, f.now)
		if err != nil {
			panic(err)
		}
		var sr msg.SignResponse
		_ = json.Unmarshal(pt, &sr)
		err = f.broker.Deliver(resp.From, resp.ID, sr)
		f.mu.Lock()
		f.delivErr = err
		f.mu.Unlock()
	}()
	return nil
}

func TestSignApproved(t *testing.T) {
	f := newFixture(t, 5*time.Second)
	sc := &msg.SignContext{Desktop: "mac", Process: &msg.Process{PID: 1, Name: "git"}}
	sig, err := f.broker.Sign(context.Background(), f.phone.KeyBlob(), []byte("payload"), 2, sc)
	if err != nil {
		t.Fatal(err)
	}
	if err := sshwire.VerifySignatureBlob(f.phone.KeyBlob(), []byte("payload"), sig); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	req := f.lastReq
	f.mu.Unlock()
	if req.Expires != f.now.Unix()+5 || req.Flags != 2 || req.Ctx == nil || req.Ctx.Process.Name != "git" ||
		!req.Reply.Relay || req.Reply.Endpoints[0] != "http://100.1.2.3:7465" {
		t.Fatalf("request plaintext %+v", req)
	}
	if f.broker.Pending() != 0 {
		t.Fatal("pending leaked")
	}
}

func TestSignFailures(t *testing.T) {
	cases := []struct {
		dec  testphone.Decision
		want error
	}{
		{testphone.Deny, ErrDenied},
		{testphone.Fail, ErrPhone},
		{testphone.BadSignature, ErrBadSignature},
		{testphone.Ignore, ErrTimeout},
	}
	for _, c := range cases {
		f := newFixture(t, 200*time.Millisecond)
		f.phone.Decide = func(msg.SignRequest) testphone.Decision { return c.dec }
		_, err := f.broker.Sign(context.Background(), f.phone.KeyBlob(), []byte("x"), 0, nil)
		if !errors.Is(err, c.want) {
			t.Fatalf("decision %d: got %v, want %v", c.dec, err, c.want)
		}
		if f.broker.Pending() != 0 {
			t.Fatalf("decision %d: pending leaked", c.dec)
		}
	}
}

func TestPhoneErrorTextIsSurfaced(t *testing.T) {
	f := newFixture(t, time.Second)
	f.phone.Decide = func(msg.SignRequest) testphone.Decision { return testphone.Fail }
	_, err := f.broker.Sign(context.Background(), f.phone.KeyBlob(), []byte("x"), 0, nil)
	if err == nil || !strings.Contains(err.Error(), "simulated failure") {
		t.Fatalf("err %v", err)
	}
}

func TestUnknownKeyAndPushError(t *testing.T) {
	f := newFixture(t, time.Second)
	if _, err := f.broker.Sign(context.Background(), []byte("nope"), []byte("x"), 0, nil); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("unknown key: %v", err)
	}
	f.pushErr = errors.New("relay down")
	_, err := f.broker.Sign(context.Background(), f.phone.KeyBlob(), []byte("x"), 0, nil)
	if err == nil || !strings.Contains(err.Error(), "relay down") || f.broker.Pending() != 0 {
		t.Fatalf("push error: %v pending=%d", err, f.broker.Pending())
	}
}

func TestContextCancel(t *testing.T) {
	f := newFixture(t, 10*time.Second)
	f.phone.Decide = func(msg.SignRequest) testphone.Decision { return testphone.Ignore }
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(50 * time.Millisecond); cancel() }()
	_, err := f.broker.Sign(ctx, f.phone.KeyBlob(), []byte("x"), 0, nil)
	if !errors.Is(err, context.Canceled) || f.broker.Pending() != 0 {
		t.Fatalf("cancel: %v pending=%d", err, f.broker.Pending())
	}
}

func TestDeliverChecks(t *testing.T) {
	f := newFixture(t, 2*time.Second)
	f.phone.Decide = func(msg.SignRequest) testphone.Decision { return testphone.Ignore }
	if err := f.broker.Deliver(f.phone.ID(), "unknown", msg.SignResponse{Status: "denied"}); !errors.Is(err, ErrNoPending) {
		t.Fatalf("unknown id: %v", err)
	}
	done := make(chan error, 1)
	var envID string
	f.broker.pusher = PusherFunc(func(_ context.Context, _ store.Phone, env *proto.Envelope) error {
		envID = env.ID
		go func() {
			if err := f.broker.Deliver("someone-else", env.ID, msg.SignResponse{Status: "denied"}); !errors.Is(err, ErrWrongPeer) {
				done <- err
				return
			}
			done <- f.broker.Deliver(f.phone.ID(), env.ID, msg.SignResponse{Status: "denied"})
		}()
		return nil
	})
	_, err := f.broker.Sign(context.Background(), f.phone.KeyBlob(), []byte("x"), 0, nil)
	if !errors.Is(err, ErrDenied) {
		t.Fatalf("sign: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("deliver: %v", err)
	}
	// A second delivery for the same id finds nothing.
	if err := f.broker.Deliver(f.phone.ID(), envID, msg.SignResponse{Status: "denied"}); !errors.Is(err, ErrNoPending) {
		t.Fatalf("dup: %v", err)
	}
}

func TestConcurrentSigns(t *testing.T) {
	f := newFixture(t, 5*time.Second)
	f.broker.maxPending, f.broker.keyRate = 64, 6000 // this test is about concurrency, not limits
	var wg sync.WaitGroup
	errs := make(chan error, 32)
	for i := range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			data := []byte{byte(i)}
			sig, err := f.broker.Sign(context.Background(), f.phone.KeyBlob(), data, 0, nil)
			if err == nil {
				err = sshwire.VerifySignatureBlob(f.phone.KeyBlob(), data, sig)
			}
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if f.broker.Pending() != 0 {
		t.Fatal("pending leaked")
	}
}

func waitPending(t *testing.T, b *Broker, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for b.Pending() != n {
		if time.Now().After(deadline) {
			t.Fatalf("pending = %d, want %d", b.Pending(), n)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestMaxPendingCap(t *testing.T) {
	f := newFixture(t, 10*time.Second)
	f.broker.maxPending = 2
	f.phone.Decide = func(msg.SignRequest) testphone.Decision { return testphone.Ignore }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 2)
	for range 2 {
		go func() { _, err := f.broker.Sign(ctx, f.phone.KeyBlob(), []byte("x"), 0, nil); done <- err }()
	}
	waitPending(t, f.broker, 2)
	// Pending is recorded before the push: wait until both pushes happened,
	// or a late push of the second request looks like the over-cap one.
	var pushesBefore int
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		f.mu.Lock()
		pushesBefore = f.pushes
		f.mu.Unlock()
		if pushesBefore >= 2 || time.Now().After(deadline) {
			break
		}
	}
	start := time.Now()
	if _, err := f.broker.Sign(context.Background(), f.phone.KeyBlob(), []byte("x"), 0, nil); !errors.Is(err, ErrTooManyPending) {
		t.Fatalf("got %v", err)
	}
	if time.Since(start) > time.Second {
		t.Fatal("cap must fail immediately")
	}
	f.mu.Lock()
	if f.pushes != pushesBefore {
		t.Fatal("over-cap request must not reach the phone")
	}
	f.mu.Unlock()
	cancel()
	<-done
	<-done
	waitPending(t, f.broker, 0)
}

func TestPerKeyRate(t *testing.T) {
	f := newFixture(t, 5*time.Second)
	f.broker.keyRate = 9 // per minute; burst 3, one token per ~6.7 s
	for i := range 3 {
		if _, err := f.broker.Sign(context.Background(), f.phone.KeyBlob(), []byte{byte(i)}, 0, nil); err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
	}
	if _, err := f.broker.Sign(context.Background(), f.phone.KeyBlob(), []byte("x"), 0, nil); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("4th: %v", err)
	}
	f.mu.Lock()
	f.now = f.now.Add(7 * time.Second)
	f.mu.Unlock()
	if _, err := f.broker.Sign(context.Background(), f.phone.KeyBlob(), []byte("y"), 0, nil); err != nil {
		t.Fatalf("after refill: %v", err)
	}
}

func TestNoReplyPathFailsBeforePush(t *testing.T) {
	f := newFixture(t, 5*time.Second)
	f.broker.reply = func() msg.Reply { return msg.Reply{} }
	if _, err := f.broker.Sign(context.Background(), f.phone.KeyBlob(), []byte("x"), 0, nil); !errors.Is(err, ErrNoReplyPath) {
		t.Fatalf("got %v", err)
	}
	if f.pushes != 0 {
		t.Fatal("request without a reply path must not be pushed")
	}
	// Relay only (no endpoints) is fine.
	f.broker.reply = func() msg.Reply { return msg.Reply{Relay: true} }
	if _, err := f.broker.Sign(context.Background(), f.phone.KeyBlob(), []byte("x"), 0, nil); err != nil {
		t.Fatal(err)
	}
}

func TestClientDisconnectCancelsPromptly(t *testing.T) {
	f := newFixture(t, 30*time.Second)
	f.phone.Decide = func(msg.SignRequest) testphone.Decision { return testphone.Ignore }
	ctx, cancel := context.WithCancelCause(context.Background())
	go func() { waitPending(t, f.broker, 1); cancel(ErrClientDisconnected) }()
	start := time.Now()
	_, err := f.broker.Sign(ctx, f.phone.KeyBlob(), []byte("x"), 0, nil)
	if !errors.Is(err, ErrClientDisconnected) || time.Since(start) > 2*time.Second || f.broker.Pending() != 0 {
		t.Fatalf("err=%v after=%v pending=%d", err, time.Since(start), f.broker.Pending())
	}
}

func TestOutboxLivesExactlyAsLongAsThePendingEntry(t *testing.T) {
	f := newFixture(t, 10*time.Second)
	f.phone.Decide = func(msg.SignRequest) testphone.Decision { return testphone.Ignore }
	pushed := make(chan *proto.Envelope, 1)
	f.broker.pusher = PusherFunc(func(_ context.Context, _ store.Phone, env *proto.Envelope) error {
		pushed <- env
		return nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _, _ = f.broker.Sign(ctx, f.phone.KeyBlob(), []byte("x"), 0, nil); close(done) }()
	env := <-pushed
	got, ok := f.broker.Outbox(env.ID)
	if !ok || got.ID != env.ID || got.Kind != proto.KindSignRequest {
		t.Fatalf("outbox while pending: %v", ok)
	}
	if _, ok := f.broker.Outbox("nope"); ok {
		t.Fatal("unknown id served")
	}
	cancel()
	<-done
	if _, ok := f.broker.Outbox(env.ID); ok {
		t.Fatal("outbox entry outlived the request")
	}
}

func TestFailPhoneEndsItsPendingRequests(t *testing.T) {
	f := newFixture(t, 30*time.Second)
	f.phone.Decide = func(msg.SignRequest) testphone.Decision { return testphone.Ignore }
	errs := make(chan error, 2)
	for range 2 {
		go func() {
			_, err := f.broker.Sign(context.Background(), f.phone.KeyBlob(), []byte("x"), 0, nil)
			errs <- err
		}()
	}
	waitPending(t, f.broker, 2)
	if got := f.broker.PendingPhones(); len(got) != 1 || got[0] != f.phone.ID() {
		t.Fatalf("pending phones %v", got)
	}
	if n := f.broker.FailPhone("someone-else", ErrPhoneUnpaired); n != 0 {
		t.Fatalf("failed %d requests of another phone", n)
	}
	start := time.Now()
	if n := f.broker.FailPhone(f.phone.ID(), ErrPhoneUnpaired); n != 2 {
		t.Fatalf("failed %d, want 2", n)
	}
	for range 2 {
		if err := <-errs; !errors.Is(err, ErrPhoneUnpaired) {
			t.Fatalf("got %v", err)
		}
	}
	if time.Since(start) > time.Second || f.broker.Pending() != 0 || len(f.broker.PendingPhones()) != 0 {
		t.Fatal("pending requests not failed promptly")
	}
}
