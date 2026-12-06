package pairing

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/leros1337/silo/agent/internal/fsutil"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/leros1337/silo/agent/internal/store"
	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/proto"
)

var t0 = time.Unix(1764800000, 0)

func newSession(t *testing.T) (string, []byte) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "pairing.json")
	secret, s := NewSession(t0)
	raw, _ := json.Marshal(s)
	if len(secret) != msg.PairSecretLen || s.Exp != t0.Add(TTL).Unix() || s.State != StatePending || bytes.Contains(raw, secret) ||
		strings.Contains(string(raw), proto.EncodeB64(secret)) {
		t.Fatalf("session %+v", s)
	}
	if err := WriteSession(path, s); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(path)
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v", st.Mode().Perm())
		}
	}
	return path, secret
}

func candidate(id string) store.Phone {
	return store.Phone{ID: id, Name: "phone " + id, KEM: []byte{4}, Sig: []byte{4},
		Keys: []store.Key{{Name: "k", Blob: []byte("b"), Policy: msg.PolicyUserPresence}}}
}

func TestProposeAndDecide(t *testing.T) {
	path, secret := newSession(t)
	v := &Verifier{Path: path}
	if v.Status(t0) != nil {
		t.Fatal("pending session should accept pair_confirm")
	}
	wrong := bytes.Clone(secret)
	wrong[0] ^= 1
	if _, err := v.Propose(wrong, candidate("a"), "111111", t0); !errors.Is(err, ErrBadSecret) {
		t.Fatalf("wrong secret: %v", err)
	}
	if _, err := v.Propose(secret[:31], candidate("a"), "111111", t0); !errors.Is(err, ErrBadSecret) {
		t.Fatalf("short secret: %v", err)
	}
	fresh, err := v.Propose(secret, candidate("a"), "123456", t0.Add(time.Minute))
	if err != nil || !fresh {
		t.Fatalf("propose: %v %v", fresh, err)
	}
	s, _ := ReadSession(path)
	if s.State != StateAwaiting || s.Candidate == nil || s.Candidate.ID != "a" || s.SAS != "123456" || s.ProposedAt != t0.Add(time.Minute).Unix() {
		t.Fatalf("session %+v", s)
	}
	// The same phone retrying re-attaches; another phone is refused (single use).
	if v.Status(t0) != nil {
		t.Fatal("awaiting session should still pass the gate for retries")
	}
	if fresh, err := v.Propose(secret, candidate("a"), "123456", t0); err != nil || fresh {
		t.Fatalf("retry: %v %v", fresh, err)
	}
	if _, err := v.Propose(secret, candidate("b"), "654321", t0); !errors.Is(err, ErrUsed) {
		t.Fatalf("second phone: %v", err)
	}
	if err := Decide(path, true); err != nil {
		t.Fatal(err)
	}
	if s, _ := ReadSession(path); s.State != StateConfirmed {
		t.Fatalf("state %s", s.State)
	}
	if err := Decide(path, false); !errors.Is(err, ErrNotAwaiting) {
		t.Fatalf("decide twice: %v", err)
	}
	if !errors.Is(v.Status(t0), ErrUsed) {
		t.Fatal("decided session must not accept pair_confirm")
	}
}

func TestProposeExpiredAndMissing(t *testing.T) {
	path, secret := newSession(t)
	v := &Verifier{Path: path}
	if _, err := v.Propose(secret, candidate("a"), "1", t0.Add(TTL+time.Second)); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired: %v", err)
	}
	if !errors.Is(v.Status(t0.Add(TTL+time.Second)), ErrExpired) {
		t.Fatal("expired status")
	}
	missing := &Verifier{Path: filepath.Join(t.TempDir(), "none.json")}
	if _, err := missing.Propose(secret, candidate("a"), "1", t0); !errors.Is(err, ErrNoSession) {
		t.Fatalf("missing: %v", err)
	}
	if !errors.Is(missing.Status(t0), ErrNoSession) {
		t.Fatal("missing status")
	}
	if err := Decide(missing.Path, true); !errors.Is(err, ErrNoSession) {
		t.Fatal("decide missing")
	}
}

func TestConcurrentProposeOnlyOneWins(t *testing.T) {
	path, secret := newSession(t)
	v := &Verifier{Path: path}
	var wins atomic.Int32
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if fresh, err := v.Propose(secret, candidate(string(rune('a'+i))), "1", t0); err == nil && fresh {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("wins = %d", wins.Load())
	}
}

type coordRig struct {
	path    string
	secret  []byte
	store   *store.Store
	c       *Coordinator
	mu      sync.Mutex
	decided []Outcome
}

func newCoord(t *testing.T, hold time.Duration) *coordRig {
	t.Helper()
	r := &coordRig{}
	r.path, r.secret = newSession(t)
	r.store, _ = store.Open(filepath.Join(t.TempDir(), "phones.json"))
	r.c = &Coordinator{Verifier: &Verifier{Path: r.path}, Store: r.store, DesktopID: "desk", Hold: hold, Poll: 5 * time.Millisecond,
		Now: func() time.Time { return t0 },
		OnDecided: func(p store.Phone, o Outcome) {
			r.mu.Lock()
			r.decided = append(r.decided, o)
			r.mu.Unlock()
		}}
	return r
}

func (r *coordRig) wait(t *testing.T, w *Wait) Outcome {
	t.Helper()
	select {
	case <-w.Done():
		return w.Outcome()
	case <-time.After(5 * time.Second):
		t.Fatal("no outcome")
	}
	return ""
}

func (r *coordRig) callbacks() []Outcome {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Outcome(nil), r.decided...)
}

func TestCoordinatorConfirm(t *testing.T) {
	r := newCoord(t, 5*time.Second)
	w, err := r.c.Propose(r.secret, candidate("a"), t0)
	if err != nil {
		t.Fatal(err)
	}
	s, _ := ReadSession(r.path)
	if s.SAS != msg.SAS("desk", "a", r.secret) {
		t.Fatalf("SAS %q", s.SAS)
	}
	if _, ok := r.store.Get("a"); ok {
		t.Fatal("phone stored before confirmation")
	}
	// A retry from the same phone gets the same wait.
	w2, err := r.c.Propose(r.secret, candidate("a"), t0)
	if err != nil || w2 != w {
		t.Fatalf("retry: %v same=%v", err, w2 == w)
	}
	if err := Decide(r.path, true); err != nil {
		t.Fatal(err)
	}
	if o := r.wait(t, w); o != OutcomePaired {
		t.Fatalf("outcome %s", o)
	}
	p, ok := r.store.Get("a")
	if !ok || p.PairedAt.Unix() != t0.Unix() {
		t.Fatalf("stored %+v %v", p, ok)
	}
	if got := r.callbacks(); len(got) != 1 || got[0] != OutcomePaired {
		t.Fatalf("callbacks %v", got)
	}
}

func TestCoordinatorDecline(t *testing.T) {
	r := newCoord(t, 5*time.Second)
	w, _ := r.c.Propose(r.secret, candidate("a"), t0)
	_ = Decide(r.path, false)
	if o := r.wait(t, w); o != OutcomeDeclined {
		t.Fatalf("outcome %s", o)
	}
	if _, ok := r.store.Get("a"); ok {
		t.Fatal("declined phone stored")
	}
	if got := r.callbacks(); len(got) != 1 || got[0] != OutcomeDeclined {
		t.Fatalf("callbacks %v", got)
	}
}

func TestCoordinatorTimeout(t *testing.T) {
	r := newCoord(t, 50*time.Millisecond)
	w, _ := r.c.Propose(r.secret, candidate("a"), t0)
	if o := r.wait(t, w); o != OutcomeExpired {
		t.Fatalf("outcome %s", o)
	}
	if s, _ := ReadSession(r.path); s.State != StateExpired {
		t.Fatalf("state %s", s.State)
	}
	if _, ok := r.store.Get("a"); ok {
		t.Fatal("expired phone stored")
	}
	if err := Decide(r.path, true); !errors.Is(err, ErrNotAwaiting) {
		t.Fatal("a late yes must not count")
	}
}

func TestCoordinatorAbortedSession(t *testing.T) {
	r := newCoord(t, 5*time.Second)
	w, _ := r.c.Propose(r.secret, candidate("a"), t0)
	if err := fsutil.Remove(r.path); err != nil { // the pair CLI was interrupted
		t.Fatal(err)
	}
	if o := r.wait(t, w); o != OutcomeDeclined {
		t.Fatalf("outcome %s", o)
	}
}

func TestWaitFor(t *testing.T) {
	path, secret := newSession(t)
	go func() {
		time.Sleep(20 * time.Millisecond)
		_, _ = (&Verifier{Path: path}).Propose(secret, candidate("x"), "1", t0)
	}()
	s, err := WaitFor(context.Background(), path, 5*time.Millisecond, func(s Session) bool { return s.State != StatePending })
	if err != nil || s.State != StateAwaiting || s.Candidate.ID != "x" {
		t.Fatalf("%+v %v", s, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := WaitFor(ctx, path, time.Millisecond, func(Session) bool { return false }); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel: %v", err)
	}
}

func TestPayloadAndQR(t *testing.T) {
	id, _ := proto.GenerateIdentity()
	secret, s := NewSession(t0)
	p := Payload(id, "mac", "darwin", []string{"http://100.1.2.3:7465"}, "https://relay.example", secret, s.Exp)
	if p.V != 1 || p.ID != id.ID() || proto.DeviceID(p.Sig) != p.ID || !bytes.Equal(p.Secret, secret) {
		t.Fatalf("payload %+v", p)
	}
	u, err := p.URL()
	if err != nil {
		t.Fatal(err)
	}
	if back, err := msg.ParsePairURL(u); err != nil || back.ID != p.ID {
		t.Fatalf("parse back: %v", err)
	}
	var buf bytes.Buffer
	RenderQR(&buf, u)
	if buf.Len() < 100 {
		t.Fatal("qr output too small")
	}
}

func promptRig(t *testing.T, answer string, autoYes bool, timeout time.Duration) (store.Phone, bool, string, string, error) {
	t.Helper()
	path, secret := newLiveSession(t)
	cand := candidate("phoneA")
	cand.Sig = []byte{4, 1, 2, 3}
	go func() {
		time.Sleep(10 * time.Millisecond)
		_, _ = (&Verifier{Path: path}).Propose(secret, cand, msg.SAS("desk", cand.ID, secret), time.Now())
	}()
	var out bytes.Buffer
	var in *strings.Reader
	if answer != "<eof>" {
		in = strings.NewReader(answer)
	} else {
		in = strings.NewReader("")
	}
	got, ok, err := AwaitAndConfirm(context.Background(), PromptOptions{Path: path, Secret: secret, DesktopID: "desk",
		In: in, Out: &out, AutoYes: autoYes, Timeout: timeout, Poll: 5 * time.Millisecond})
	s, _ := ReadSession(path)
	return got, ok, out.String(), string(s.State), err
}

func TestAwaitAndConfirm(t *testing.T) {
	cases := []struct {
		answer  string
		autoYes bool
		want    bool
	}{
		{"y\n", false, true}, {"YES\n", false, true}, {" Yes \n", false, true},
		{"n\n", false, false}, {"yep\n", false, false}, {"\n", false, false}, {"<eof>", false, false},
		{"", true, true},
	}
	for _, c := range cases {
		got, ok, out, state, err := promptRig(t, c.answer, c.autoYes, 2*time.Second)
		if err != nil || ok != c.want || got.ID != "phoneA" {
			t.Fatalf("answer %q: ok=%v err=%v", c.answer, ok, err)
		}
		wantState := string(StateDeclined)
		if c.want {
			wantState = string(StateConfirmed)
		}
		if state != wantState {
			t.Fatalf("answer %q: state %s", c.answer, state)
		}
		fp := msg.Fingerprint([]byte{4, 1, 2, 3})
		if !strings.Contains(out, `Phone "phone phoneA" (fingerprint `+fp+`) wants to pair. Code: `) ||
			!strings.Contains(out, "Does your phone show the same code? [y/N]") {
			t.Fatalf("prompt: %q", out)
		}
		if c.autoYes && !strings.Contains(out, "--yes") {
			t.Fatalf("--yes must print a warning: %q", out)
		}
	}
}

func TestAwaitAndConfirmTimeoutDeclines(t *testing.T) {
	path, secret := newLiveSession(t)
	_, _ = (&Verifier{Path: path}).Propose(secret, candidate("a"), msg.SAS("desk", "a", secret), time.Now())
	r, w := io.Pipe() // never written: the user walked away
	defer w.Close()
	start := time.Now()
	_, ok, err := AwaitAndConfirm(context.Background(), PromptOptions{Path: path, Secret: secret, DesktopID: "desk",
		In: r, Out: io.Discard, Timeout: 50 * time.Millisecond, Poll: 5 * time.Millisecond})
	if err != nil || ok || time.Since(start) > 2*time.Second {
		t.Fatalf("timeout: ok=%v err=%v", ok, err)
	}
	if s, _ := ReadSession(path); s.State != StateDeclined {
		t.Fatalf("state %s", s.State)
	}
}

func TestAwaitAndConfirmRejectsSASMismatch(t *testing.T) {
	path, secret := newLiveSession(t)
	_, _ = (&Verifier{Path: path}).Propose(secret, candidate("a"), "000000", time.Now()) // not what we compute
	_, ok, err := AwaitAndConfirm(context.Background(), PromptOptions{Path: path, Secret: secret, DesktopID: "desk",
		In: strings.NewReader("y\n"), Out: io.Discard, Timeout: time.Second, Poll: 5 * time.Millisecond})
	if err == nil || ok {
		t.Fatalf("mismatch accepted: %v %v", ok, err)
	}
	if s, _ := ReadSession(path); s.State != StateDeclined {
		t.Fatalf("state %s", s.State)
	}
}

func TestAwaitAndConfirmExpiredCode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pairing.json")
	secret, s := NewSession(time.Now().Add(-TTL - time.Second))
	_ = WriteSession(path, s)
	_, _, err := AwaitAndConfirm(context.Background(), PromptOptions{Path: path, Secret: secret, DesktopID: "desk",
		In: strings.NewReader(""), Out: io.Discard, Poll: 5 * time.Millisecond})
	if !errors.Is(err, ErrExpired) {
		t.Fatalf("got %v", err)
	}
}

// newLiveSession is newSession created at the real current time (the
// prompt checks expiry against the wall clock).
func newLiveSession(t *testing.T) (string, []byte) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "pairing.json")
	secret, s := NewSession(time.Now())
	if err := WriteSession(path, s); err != nil {
		t.Fatal(err)
	}
	return path, secret
}
