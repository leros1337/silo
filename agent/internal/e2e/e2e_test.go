// Package e2e runs the whole desktop agent in-process against a software phone.
package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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
	"github.com/leros1337/silo/agent/internal/pairing"
	"github.com/leros1337/silo/agent/internal/store"
	"github.com/leros1337/silo/agent/internal/testphone"
	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/proto"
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
	acks    []string   // pair_ack statuses received by the phone
	logBuf  syncBuffer // daemon log (text), for asserting user-facing messages
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// pushFunc is how the daemon wakes the phone in a given test.
type pushFunc func(e *env, p store.Phone, envl *proto.Envelope) error

// directPush simulates APNs + the app: the phone opens the request and posts
// its answer to the reply endpoints from the plaintext (the real inbox).
func directPush(e *env, _ store.Phone, envl *proto.Envelope) error {
	if envl.Kind == proto.KindPairAck {
		e.recordAck(envl)
		return nil
	}
	go func() {
		resp, req, err := e.phone.HandleSignRequest(envl)
		if errors.Is(err, testphone.ErrUnknownDesktop) {
			return // unpaired while the push was in flight: the app drops it too (§4.5)
		}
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

// agentAddr is a per-test agent endpoint: a unix socket in dir, or on
// Windows a named pipe (the agent never listens on a socket file there).
func agentAddr(dir string) string {
	if runtime.GOOS == "windows" {
		return `\\.\pipe\silo-e2e-` + filepath.Base(dir)
	}
	return filepath.Join(dir, "agent.sock")
}

// dialAgent connects to the test agent (socket or pipe).
func dialAgent(t testing.TB, addr string) net.Conn {
	t.Helper()
	c, err := listener.Dial(addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// skipOpenSSHOnWindows: the OpenSSH tools first on PATH in CI's Git Bash are
// MSYS builds that can't open named pipes; macOS and Linux cover these.
func skipOpenSSHOnWindows(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("real OpenSSH client tests run on macOS and Linux")
	}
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
	return startFull(t, timeout, push, relayURL, nil, mods...)
}

// startWith starts a direct-push daemon with extra daemon options.
func startWith(t *testing.T, extra daemon.Options) *env {
	t.Helper()
	return startFull(t, 10*time.Second, directPush, "", func(o *daemon.Options) { o.PairHold = extra.PairHold })
}

func startFull(t *testing.T, timeout time.Duration, push pushFunc, relayURL string, optMod func(*daemon.Options), mods ...func(*config.Config)) *env {
	t.Helper()
	e := &env{t: t, dir: shortTempDir(t), done: make(chan error, 1)}
	e.sock = agentAddr(e.dir)
	id, _, err := config.LoadOrCreateIdentity(config.Paths{Dir: e.dir}.Identity())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Defaults()
	cfg.Name = "test-desktop"
	cfg.RequestTimeout = config.Duration(timeout)
	cfg.RelayURL = relayURL
	cfg.SocketPath, cfg.PipeName = e.sock, e.sock // only the one for this OS is used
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
	opts := daemon.Options{Dir: e.dir, Config: cfg, Identity: id, AgentListener: agentL, InboxListeners: []net.Listener{inboxL},
		Log: slog.New(slog.NewTextHandler(&e.logBuf, nil))}
	if optMod != nil {
		optMod(&opts)
	}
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
	res := e.pairAs(e.phone, endpoints, "y\n")
	if res.code != http.StatusOK || !res.confirmed {
		e.t.Fatalf("pair_confirm: %d confirmed=%v prompt=%q err=%v", res.code, res.confirmed, res.prompt, res.err)
	}
}

// pairResult is what one pairing attempt produced.
type pairResult struct {
	code      int    // HTTP answer to the phone's pair_confirm
	via       string // where the phone delivered it
	prompt    string // what `silo-agent pair` printed
	confirmed bool   // the CLI answer
	err       error  // CLI error
}

// startPairing writes a fresh session (as `silo-agent pair` does) and
// returns the scanned QR payload plus the secret.
func (e *env) startPairing() (msg.PairPayload, []byte) {
	e.t.Helper()
	secret, s := pairing.NewSession(time.Now())
	if err := pairing.WriteSession(config.Paths{Dir: e.dir}.Pairing(), s); err != nil {
		e.t.Fatal(err)
	}
	payload := pairing.Payload(e.d.Identity(), "test-desktop", "darwin", pairing.QREndpoints(e.d.Endpoints()), e.d.RelayURL(), secret, s.Exp)
	u, err := payload.URL()
	if err != nil {
		e.t.Fatal(err)
	}
	scanned, err := msg.ParsePairURL(u)
	if err != nil {
		e.t.Fatal(err)
	}
	return scanned, secret
}

// pairAs runs one pairing: phone scans the QR and sends pair_confirm (to
// endpoints, nil = the advertised ones, then the relay), while the CLI side
// answers the prompt with answer ("" = nobody answers).
func (e *env) pairAs(phone *testphone.Phone, endpoints []string, answer string) pairResult {
	e.t.Helper()
	scanned, secret := e.startPairing()
	return e.pairScanned(phone, scanned, secret, endpoints, answer)
}

func (e *env) pairScanned(phone *testphone.Phone, scanned msg.PairPayload, secret []byte, endpoints []string, answer string) pairResult {
	e.t.Helper()
	var res pairResult
	cliDone := make(chan struct{})
	var prompt syncBuffer
	if answer != "" {
		go func() {
			defer close(cliDone)
			_, ok, err := pairing.AwaitAndConfirm(context.Background(), pairing.PromptOptions{
				Path: config.Paths{Dir: e.dir}.Pairing(), Secret: secret, DesktopID: e.d.Identity().ID(),
				In: strings.NewReader(answer), Out: &prompt, Timeout: 5 * time.Second, Poll: 10 * time.Millisecond})
			res.confirmed, res.err = ok, err
		}()
	} else {
		close(cliDone)
	}
	pc, err := phone.PairConfirm(scanned)
	if err != nil {
		e.t.Fatal(err)
	}
	if endpoints == nil {
		endpoints = scanned.Endpoints
	}
	via, code, err := testphone.Deliver(context.Background(), endpoints, scanned.Relay, scanned.ID, true, pc)
	if err != nil {
		e.t.Fatalf("deliver pair_confirm: %v", err)
	}
	phone.PairResult(scanned.ID, code)
	<-cliDone
	res.code, res.via, res.prompt = code, via, prompt.String()
	return res
}

// recordAck applies a pair_ack push to the phone and remembers its status.
func (e *env) recordAck(envl *proto.Envelope) {
	pt, openErr := proto.Open(e.phone.Identity, e.d.Identity().Peer(), envl, time.Now())
	// Apply it to the phone first, then record it, so a test that saw the
	// ack also sees its effect. After a 403 the phone has already forgotten
	// the desktop; the declined pair_ack then finds nothing to do.
	if err := e.phone.HandlePairAck(envl); err != nil && !errors.Is(err, testphone.ErrUnknownDesktop) {
		e.t.Errorf("pair_ack: %v", err)
	}
	if openErr == nil {
		var ack msg.PairAck
		_ = json.Unmarshal(pt, &ack)
		e.mu.Lock()
		e.acks = append(e.acks, ack.Status)
		e.mu.Unlock()
	}
}

// waitAcks waits until n pair_acks arrived and returns their statuses.
func (e *env) waitAcks(n int) []string {
	e.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		e.mu.Lock()
		got := append([]string(nil), e.acks...)
		e.mu.Unlock()
		if len(got) >= n {
			return got
		}
		if time.Now().After(deadline) {
			e.t.Fatalf("pair_acks: %v (want %d)", got, n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (e *env) client() (agent.ExtendedAgent, func()) {
	e.t.Helper()
	c := dialAgent(e.t, e.sock)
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
		if envl.Kind == proto.KindPairAck {
			e.recordAck(envl)
			return nil
		}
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
	if err := e.phone.Register(context.Background(), srv.URL); err != nil {
		t.Fatal(err)
	}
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
	if fr.Pushes() != 2 { // pair_ack + the sign request
		t.Fatalf("pushes %d", fr.Pushes())
	}
}

// TestSSHKeygenSignVerify drives the real OpenSSH tooling through the agent.
func TestSSHKeygenSignVerify(t *testing.T) {
	skipOpenSSHOnWindows(t)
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
	e := start(t, 30*time.Second, func(e *env, _ store.Phone, envl *proto.Envelope) error {
		if envl.Kind == proto.KindPairAck {
			e.recordAck(envl)
			return nil
		}
		captured <- envl
		return nil
	}, "")
	e.pair()
	c := dialAgent(t, e.sock)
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
		if envl.Kind == proto.KindPairAck {
			e.recordAck(envl)
			return nil
		}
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
	if err := e.phone.Register(context.Background(), srv.URL); err != nil {
		t.Fatal(err)
	}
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
