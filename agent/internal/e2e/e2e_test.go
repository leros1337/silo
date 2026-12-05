// Package e2e runs the whole desktop agent in-process against a software phone.
package e2e

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/leros1337/silo/agent/internal/config"
	"github.com/leros1337/silo/agent/internal/daemon"
	"github.com/leros1337/silo/agent/internal/fakerelay"
	"github.com/leros1337/silo/agent/internal/listener"
	"github.com/leros1337/silo/agent/internal/msg"
	"github.com/leros1337/silo/agent/internal/pairing"
	"github.com/leros1337/silo/agent/internal/proto"
	"github.com/leros1337/silo/agent/internal/store"
	"github.com/leros1337/silo/agent/internal/testphone"
)

type env struct {
	t      *testing.T
	dir    string
	sock   string
	d      *daemon.Daemon
	phone  *testphone.Phone
	inbox  string // base URL
	cancel context.CancelFunc
	done   chan error

	mu      sync.Mutex
	answers int
}

// pushFunc is how the daemon wakes the phone in a given test.
type pushFunc func(e *env, p store.Phone, envl *proto.Envelope) error

// directPush simulates APNs + the app: the phone opens the request and posts
// its answer to the reply endpoints from the plaintext (the real inbox).
func directPush(e *env, _ store.Phone, envl *proto.Envelope) error {
	go func() {
		resp, req, err := e.phone.HandleSignRequest(envl)
		if err != nil {
			e.t.Errorf("phone: %v", err)
			return
		}
		if resp == nil {
			return // Ignore
		}
		e.mu.Lock()
		e.answers++
		e.mu.Unlock()
		if _, code, err := testphone.Deliver(context.Background(), req.Reply.Endpoints, "", "", false, resp); err != nil || code != http.StatusAccepted {
			e.t.Errorf("deliver: %d %v", code, err)
		}
	}()
	return nil
}

func shortTempDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "silo-e2e")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

func start(t *testing.T, timeout time.Duration, push pushFunc, relayURL string, mods ...func(*config.Config)) *env {
	t.Helper()
	e := &env{t: t, dir: shortTempDir(t), done: make(chan error, 1)}
	e.sock = filepath.Join(e.dir, "agent.sock")
	id, _, err := config.LoadOrCreateIdentity(config.Paths{Dir: e.dir}.Identity())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Defaults()
	cfg.Name = "test-desktop"
	cfg.RequestTimeout = config.Duration(timeout)
	cfg.RelayURL = relayURL
	for _, m := range mods {
		m(&cfg)
	}

	agentL, err := listener.Listen(e.sock)
	if err != nil {
		t.Fatal(err)
	}
	inboxL, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e.inbox = "http://" + inboxL.Addr().String()
	opts := daemon.Options{Dir: e.dir, Config: cfg, Identity: id, AgentListener: agentL, InboxListeners: []net.Listener{inboxL}}
	if push != nil {
		opts.Pusher = pusherFunc(func(_ context.Context, p store.Phone, envl *proto.Envelope) error { return push(e, p, envl) })
	}
	if e.d, err = daemon.New(opts); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	e.cancel = cancel
	go func() { e.done <- e.d.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-e.done; err != nil {
			t.Errorf("daemon: %v", err)
		}
	})

	if e.phone, err = testphone.New("Test iPhone"); err != nil {
		t.Fatal(err)
	}
	return e
}

type pusherFunc func(ctx context.Context, p store.Phone, env *proto.Envelope) error

func (f pusherFunc) Push(ctx context.Context, p store.Phone, env *proto.Envelope) error {
	return f(ctx, p, env)
}

// pair runs §5 through the real inbox: the CLI side writes pairing.json, the
// phone scans the payload and posts pair_confirm to the first endpoint.
func (e *env) pair() {
	e.t.Helper()
	e.pairVia(nil)
}

// pairVia pairs, posting pair_confirm to endpoints (nil = the advertised ones).
func (e *env) pairVia(endpoints []string) {
	e.t.Helper()
	secret, s := pairing.NewSession(time.Now())
	path := config.Paths{Dir: e.dir}.Pairing()
	if err := pairing.WriteSession(path, s); err != nil {
		e.t.Fatal(err)
	}
	payload := pairing.Payload(e.d.Identity(), "test-desktop", "darwin", e.d.Endpoints(), e.d.RelayURL(), secret, s.Exp)
	u, _ := payload.URL()
	scanned, err := msg.ParsePairURL(u)
	if err != nil {
		e.t.Fatal(err)
	}
	pc, err := e.phone.PairConfirm(scanned)
	if err != nil {
		e.t.Fatal(err)
	}
	if endpoints == nil {
		endpoints = scanned.Endpoints
	}
	if _, code, err := testphone.Deliver(context.Background(), endpoints, scanned.Relay, scanned.ID, true, pc); err != nil || code != http.StatusOK {
		e.t.Fatalf("pair_confirm: %d %v", code, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if id, err := pairing.Wait(ctx, path, 10*time.Millisecond, nil); err != nil || id != e.phone.ID() {
		e.t.Fatalf("pairing wait: %q %v", id, err)
	}
}

func (e *env) client() (agent.ExtendedAgent, func()) {
	e.t.Helper()
	c, err := net.Dial("unix", e.sock)
	if err != nil {
		e.t.Fatal(err)
	}
	return agent.NewClient(c), func() { c.Close() }
}

func (e *env) pub() ssh.PublicKey {
	pk, err := ssh.ParsePublicKey(e.phone.KeyBlob())
	if err != nil {
		e.t.Fatal(err)
	}
	return pk
}

func TestEndToEndListAndSign(t *testing.T) {
	e := start(t, 10*time.Second, directPush, "")
	e.pair()
	c, closeFn := e.client()
	defer closeFn()

	keys, err := c.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 || !bytes.Equal(keys[0].Blob, e.phone.KeyBlob()) || keys[0].Comment != "test key (silo: Test iPhone)" {
		t.Fatalf("keys %+v", keys)
	}
	data := []byte("e2e data to sign")
	sig, err := c.Sign(keys[0], data)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.pub().Verify(data, sig); err != nil {
		t.Fatalf("x/crypto/ssh verify: %v", err)
	}
	// Several concurrent requests over separate connections.
	var wg sync.WaitGroup
	for i := range 5 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, closeFn := e.client()
			defer closeFn()
			d := []byte{byte(i), 1, 2, 3}
			sig, err := c.Sign(e.pub(), d)
			if err == nil {
				err = e.pub().Verify(d, sig)
			}
			if err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if n := e.d.Pending(); n != 0 {
		t.Fatalf("pending %d", n)
	}
}

func TestEndToEndDenied(t *testing.T) {
	e := start(t, 10*time.Second, directPush, "")
	e.pair()
	e.phone.Decide = func(msg.SignRequest) testphone.Decision { return testphone.Deny }
	c, closeFn := e.client()
	defer closeFn()
	if _, err := c.Sign(e.pub(), []byte("x")); err == nil {
		t.Fatal("denied request must fail")
	}
	if e.d.Pending() != 0 {
		t.Fatal("pending leaked")
	}
}

func TestEndToEndTimeout(t *testing.T) {
	e := start(t, 300*time.Millisecond, directPush, "")
	e.pair()
	e.phone.Decide = func(msg.SignRequest) testphone.Decision { return testphone.Ignore }
	c, closeFn := e.client()
	defer closeFn()
	start := time.Now()
	if _, err := c.Sign(e.pub(), []byte("x")); err == nil {
		t.Fatal("unanswered request must fail")
	}
	if el := time.Since(start); el < 250*time.Millisecond || el > 5*time.Second {
		t.Fatalf("timeout took %v", el)
	}
	if e.d.Pending() != 0 {
		t.Fatal("pending leaked")
	}
}

// TestEndToEndViaRelay exercises the production path: signed push to the
// relay, phone answers through POST /v1/relay/{id}, desktop receives it on
// its relay WebSocket. The phone has no direct endpoint.
func TestEndToEndViaRelay(t *testing.T) {
	var e *env
	fr := fakerelay.New(fakerelay.Options{})
	fr.OnPush = func(token, apnsEnv string, envl *proto.Envelope) error {
		go func() {
			resp, req, err := e.phone.HandleSignRequest(envl)
			if err != nil || resp == nil {
				t.Errorf("phone: %v", err)
				return
			}
			if !req.Reply.Relay {
				t.Error("relay flag not set")
			}
			d := e.phone.Desktop(envl.From)
			via, code, err := testphone.Deliver(context.Background(), nil, d.Relay, d.ID, true, resp)
			if err != nil || code != http.StatusAccepted || !strings.Contains(via, "/v1/relay/") {
				t.Errorf("relay deliver: %s %d %v", via, code, err)
			}
		}()
		return nil
	}
	srv := httptest.NewServer(fr)
	defer srv.Close()

	e = start(t, 10*time.Second, nil, srv.URL)
	fr.AddDesktop(e.d.Identity().Peer())
	e.pair()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := fr.WaitConnected(ctx, e.d.Identity().ID()); err != nil {
		t.Fatalf("desktop websocket: %v", err)
	}
	c, closeFn := e.client()
	defer closeFn()
	data := []byte("via relay")
	sig, err := c.Sign(e.pub(), data)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.pub().Verify(data, sig); err != nil {
		t.Fatal(err)
	}
	if fr.Pushes() != 1 {
		t.Fatalf("pushes %d", fr.Pushes())
	}
}

// TestSSHKeygenSignVerify drives the real OpenSSH tooling through the agent.
func TestSSHKeygenSignVerify(t *testing.T) {
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen not on PATH")
	}
	e := start(t, 20*time.Second, directPush, "")
	e.pair()

	dir := shortTempDir(t)
	pubLine := string(ssh.MarshalAuthorizedKey(e.pub()))
	pubFile := filepath.Join(dir, "silo.pub")
	if err := os.WriteFile(pubFile, []byte(pubLine), 0o600); err != nil {
		t.Fatal(err)
	}
	msgFile := filepath.Join(dir, "message.txt")
	if err := os.WriteFile(msgFile, []byte("tree 1234\n\nsigned commit\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	signers := filepath.Join(dir, "allowed_signers")
	if err := os.WriteFile(signers, []byte(`dev@example.com namespaces="git" `+pubLine), 0o600); err != nil {
		t.Fatal(err)
	}
	env := append(os.Environ(), "SSH_AUTH_SOCK="+e.sock)

	sign := exec.Command(keygen, "-Y", "sign", "-n", "git", "-f", pubFile, msgFile)
	sign.Env = env
	if out, err := sign.CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen -Y sign: %v\n%s", err, out)
	}
	sigFile := msgFile + ".sig"
	if _, err := os.Stat(sigFile); err != nil {
		t.Fatal(err)
	}
	in, _ := os.Open(msgFile)
	defer in.Close()
	verify := exec.Command(keygen, "-Y", "verify", "-f", signers, "-I", "dev@example.com", "-n", "git", "-s", sigFile)
	verify.Stdin = in
	if out, err := verify.CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen -Y verify: %v\n%s", err, out)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.answers != 1 {
		t.Fatalf("phone answered %d times", e.answers)
	}
}

// TestClientDisconnectDropsRequest: the SSH client hangs up while the phone
// is still deciding. The pending entry goes away at once and a late answer
// from the phone is rejected with 404 like any unknown request.
func TestClientDisconnectDropsRequest(t *testing.T) {
	captured := make(chan *proto.Envelope, 1)
	e := start(t, 30*time.Second, func(_ *env, _ store.Phone, envl *proto.Envelope) error {
		captured <- envl
		return nil
	}, "")
	e.pair()
	c, err := net.Dial("unix", e.sock)
	if err != nil {
		t.Fatal(err)
	}
	signErr := make(chan error, 1)
	go func() { _, err := agent.NewClient(c).Sign(e.pub(), []byte("x")); signErr <- err }()
	req := <-captured
	if e.d.Pending() != 1 {
		t.Fatalf("pending %d", e.d.Pending())
	}
	start := time.Now()
	c.Close()
	<-signErr
	for e.d.Pending() != 0 {
		if time.Since(start) > 2*time.Second {
			t.Fatal("pending entry not dropped after disconnect")
		}
		time.Sleep(5 * time.Millisecond)
	}
	resp, sr, err := e.phone.HandleSignRequest(req)
	if err != nil || resp == nil {
		t.Fatal(err)
	}
	if _, code, err := testphone.Deliver(context.Background(), sr.Reply.Endpoints, "", "", false, resp); err != nil || code != http.StatusNotFound {
		t.Fatalf("late answer: %d %v", code, err)
	}
}

// TestThrottledPhoneFallsBackToRelay: the inbox locks out an IP that keeps
// sending bad envelopes (503, never 4xx), so a legitimate phone behind that IP
// still gets its answer through via the relay.
func TestThrottledPhoneFallsBackToRelay(t *testing.T) {
	var e *env
	via := make(chan string, 1)
	fr := fakerelay.New(fakerelay.Options{})
	fr.OnPush = func(_, _ string, envl *proto.Envelope) error {
		go func() {
			resp, req, err := e.phone.HandleSignRequest(envl)
			if err != nil || resp == nil {
				t.Errorf("phone: %v", err)
				return
			}
			d := e.phone.Desktop(envl.From)
			v, code, err := testphone.Deliver(context.Background(), req.Reply.Endpoints, d.Relay, d.ID, req.Reply.Relay, resp)
			if err != nil || code != http.StatusAccepted {
				t.Errorf("deliver: %s %d %v", v, code, err)
			}
			via <- v
		}()
		return nil
	}
	srv := httptest.NewServer(fr)
	defer srv.Close()
	e = start(t, 10*time.Second, nil, srv.URL)
	fr.AddDesktop(e.d.Identity().Peer())
	e.pair()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := fr.WaitConnected(ctx, e.d.Identity().ID()); err != nil {
		t.Fatal(err)
	}

	// Ten forged envelopes from this IP trigger the lockout.
	stranger, _ := proto.GenerateIdentity()
	for range 10 {
		bad, _ := proto.Seal(stranger, e.d.Identity().Peer(), proto.KindSignResponse, proto.RandomID(), time.Now(), []byte("{}"))
		if _, code, _ := testphone.Deliver(context.Background(), []string{e.inbox}, "", "", false, bad); code != http.StatusUnauthorized {
			t.Fatalf("forged envelope: %d", code)
		}
	}

	c, closeFn := e.client()
	defer closeFn()
	data := []byte("through the relay")
	sig, err := c.Sign(e.pub(), data)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.pub().Verify(data, sig); err != nil {
		t.Fatal(err)
	}
	if v := <-via; !strings.Contains(v, "/v1/relay/") {
		t.Fatalf("answer went via %s, expected the relay", v)
	}
}
