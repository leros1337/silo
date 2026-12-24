package sshagent

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/leros1337/silo/agent/internal/broker"
	"github.com/leros1337/silo/agent/internal/store"
	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/sshwire"
)

type fakeKeys struct{ phones []store.Phone }

func (f fakeKeys) Phones() []store.Phone { return f.phones }

type fakeSigner struct {
	key *ecdsa.PrivateKey
	mu  sync.Mutex
	sc  *msg.SignContext
	err error
}

func (f *fakeSigner) Sign(_ context.Context, keyBlob, data []byte, _ uint32, sc *msg.SignContext) ([]byte, error) {
	f.mu.Lock()
	f.sc = sc
	err := f.err
	f.mu.Unlock()
	if err != nil {
		return nil, err
	}
	x963, _ := f.key.PublicKey.Bytes()
	if string(sshwire.PublicKeyBlob(x963)) != string(keyBlob) {
		return nil, errors.New("wrong key")
	}
	h := sha256.Sum256(data)
	r, s, _ := ecdsa.Sign(rand.Reader, f.key, h[:])
	raw := make([]byte, 64)
	r.FillBytes(raw[:32])
	s.FillBytes(raw[32:])
	return sshwire.SignatureBlob(raw), nil
}

func (f *fakeSigner) last() *msg.SignContext { f.mu.Lock(); defer f.mu.Unlock(); return f.sc }

type harness struct {
	client agent.ExtendedAgent
	signer *fakeSigner
	pub    ssh.PublicKey
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	x963, _ := k.PublicKey.Bytes()
	blob := sshwire.PublicKeyBlob(x963)
	pub, _ := ssh.ParsePublicKey(blob)
	signer := &fakeSigner{key: k}
	srv := &Server{
		Keys:    fakeKeys{phones: []store.Phone{{ID: "p1", Name: "Alice's iPhone", Keys: []store.Key{{Name: "GitHub", Blob: blob}, {Name: "broken", Blob: []byte("junk")}}}}},
		Signer:  signer,
		Desktop: "mac-studio",
		PeerInfo: func(net.Conn) *msg.Process {
			return &msg.Process{PID: 42, Name: "git", Chain: []string{"ssh", "git"}}
		},
	}
	a, b := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { srv.ServeConn(ctx, b); close(done) }()
	t.Cleanup(func() { cancel(); a.Close(); <-done })
	return &harness{client: agent.NewClient(a), signer: signer, pub: pub}
}

func TestList(t *testing.T) {
	h := newHarness(t)
	keys, err := h.client.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 || keys[0].Comment != "GitHub (silo: Alice's iPhone)" || keys[0].Format != "ecdsa-sha2-nistp256" {
		t.Fatalf("keys %+v", keys)
	}
}

func TestSignAttachesContext(t *testing.T) {
	h := newHarness(t)
	sig, err := h.client.Sign(h.pub, []byte("data"))
	if err != nil {
		t.Fatal(err)
	}
	if err := h.pub.Verify([]byte("data"), sig); err != nil {
		t.Fatal(err)
	}
	sc := h.signer.last()
	if sc == nil || sc.Desktop != "mac-studio" || sc.Process == nil || sc.Process.Name != "git" || sc.SessionBind != nil {
		t.Fatalf("ctx %+v", sc)
	}
	if _, err := h.client.SignWithFlags(h.pub, []byte("data"), agent.SignatureFlagRsaSha256); err != nil {
		t.Fatal(err)
	}
}

func TestSignErrorPropagates(t *testing.T) {
	h := newHarness(t)
	h.signer.err = errors.New("denied")
	if _, err := h.client.Sign(h.pub, []byte("x")); err == nil {
		t.Fatal("expected error")
	}
}

func sessionBind(t *testing.T, sessionID []byte, forwarding bool, corrupt bool) ([]byte, []byte) {
	t.Helper()
	_, hk, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(hk)
	sig, _ := signer.Sign(rand.Reader, sessionID)
	if corrupt {
		sig.Blob[0] ^= 1
	}
	hostKey := signer.PublicKey().Marshal()
	payload := ssh.Marshal(struct {
		HostKey   []byte
		SessionID []byte
		Signature []byte
		Forward   bool
	}{hostKey, sessionID, ssh.Marshal(sig), forwarding})
	return hostKey, payload
}

func TestSessionBind(t *testing.T) {
	h := newHarness(t)
	sid1, sid2 := []byte("session-one-0123456789abcdef0123"), []byte("session-two-0123456789abcdef0123")
	hk1, p1 := sessionBind(t, sid1, false, false)
	hk2, p2 := sessionBind(t, sid2, false, false)
	for _, p := range [][]byte{p1, p2} {
		if _, err := h.client.Extension("session-bind@openssh.com", p); err != nil {
			t.Fatalf("bind: %v", err)
		}
	}
	keyBlob := h.pub.Marshal()
	// userauth data for session 1 picks bind 1.
	if _, err := h.client.Sign(h.pub, sshwire.UserAuthData(sid1, "git", false, keyBlob, nil)); err != nil {
		t.Fatal(err)
	}
	if sb := h.signer.last().SessionBind; sb == nil || string(sb.HostKey) != string(hk1) || sb.Forwarded || !h.signer.last().Local {
		t.Fatalf("bind for sid1: %+v", sb)
	}
	// The phone can check the host key itself: the signature is over sid1.
	hk, _ := ssh.ParsePublicKey(hk1)
	sig := new(ssh.Signature)
	if err := ssh.Unmarshal(h.signer.last().SessionBind.Signature, sig); err != nil {
		t.Fatal(err)
	}
	if err := hk.Verify(sid1, sig); err != nil {
		t.Fatal(err)
	}
	// Other data falls back to the most recent bind.
	if _, err := h.client.Sign(h.pub, sshwire.SSHSIGData("git", "sha512", make([]byte, 64))); err != nil {
		t.Fatal(err)
	}
	if sb := h.signer.last().SessionBind; sb == nil || string(sb.HostKey) != string(hk2) || sb.Signature != nil || h.signer.last().Local {
		t.Fatalf("fallback bind: %+v", sb)
	}
	// So does a login for a session nobody bound.
	if _, err := h.client.Sign(h.pub, sshwire.UserAuthData([]byte("other"), "git", false, keyBlob, nil)); err != nil {
		t.Fatal(err)
	}
	if sc := h.signer.last(); sc.SessionBind.Signature != nil || sc.Local {
		t.Fatalf("unmatched session: %+v", sc)
	}
}

// ssh -A to a host, then ssh from there to another one: the second bind isn't a
// forwarding bind, but the request still comes from the remote host.
func TestForwardedIsSticky(t *testing.T) {
	for _, corrupt := range []bool{false, true} {
		h := newHarness(t)
		sid := []byte("inner")
		_, outer := sessionBind(t, []byte("outer"), true, corrupt)
		_, inner := sessionBind(t, sid, false, false)
		_, _ = h.client.Extension("session-bind@openssh.com", outer) // ssh ignores a refusal
		for _, bound := range []bool{false, true} {
			if bound {
				if _, err := h.client.Extension("session-bind@openssh.com", inner); err != nil {
					t.Fatal(err)
				}
			}
			for _, data := range [][]byte{sshwire.UserAuthData(sid, "git", false, h.pub.Marshal(), nil),
				sshwire.SSHSIGData("git", "sha512", make([]byte, 64))} {
				if _, err := h.client.Sign(h.pub, data); err != nil {
					t.Fatal(err)
				}
				if sc := h.signer.last(); sc.SessionBind == nil || !sc.SessionBind.Forwarded || sc.Local {
					t.Fatalf("corrupt=%v bound=%v: %+v", corrupt, bound, sc)
				}
			}
		}
	}
}

func TestLocalWithoutBinds(t *testing.T) {
	login := sshwire.UserAuthData([]byte("s"), "git", false, []byte("k"), nil)
	gitSig := sshwire.SSHSIGData("git", "sha512", make([]byte, 64))
	for _, c := range []struct {
		name  string
		proc  *msg.Process
		tried bool
		data  []byte
		want  bool
	}{
		{"ssh-keygen", &msg.Process{Name: "ssh-keygen"}, false, gitSig, true},
		{"silo-agent sign", &msg.Process{Name: "silo-agent"}, false, gitSig, true},
		{"ssh login", &msg.Process{Name: "ssh"}, false, login, true},
		{"old ssh forwarding", &msg.Process{Name: "ssh"}, false, gitSig, false},
		{"old ssh forwarding (Windows)", &msg.Process{Name: "SSH.EXE"}, false, gitSig, false},
		{"unknown peer", nil, false, gitSig, false},
		{"nameless peer", &msg.Process{PID: 4}, false, gitSig, false},
		{"refused bind", &msg.Process{Name: "ssh"}, true, login, false},
	} {
		a := &connAgent{proc: c.proc, bindTried: c.tried}
		if sb, local := a.origin(c.data); local != c.want || sb != nil {
			t.Errorf("%s: local=%v bind=%+v", c.name, local, sb)
		}
	}
}

func TestSessionBindRejectsBadSignature(t *testing.T) {
	h := newHarness(t)
	_, p := sessionBind(t, []byte("sid"), false, true)
	if _, err := h.client.Extension("session-bind@openssh.com", p); err == nil || errors.Is(err, agent.ErrExtensionUnsupported) {
		t.Fatalf("bad bind: %v", err)
	}
	if _, err := h.client.Extension("session-bind@openssh.com", []byte("garbage")); err == nil {
		t.Fatal("garbage bind accepted")
	}
}

func TestUnsupportedOperations(t *testing.T) {
	h := newHarness(t)
	if _, err := h.client.Extension("query", nil); !errors.Is(err, agent.ErrExtensionUnsupported) {
		t.Fatalf("unknown extension: %v", err)
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err := h.client.Add(agent.AddedKey{PrivateKey: k}); err == nil {
		t.Fatal("add must fail")
	}
	if err := h.client.Remove(h.pub); err == nil {
		t.Fatal("remove must fail")
	}
	if err := h.client.RemoveAll(); err == nil {
		t.Fatal("removeall must fail")
	}
	if err := h.client.Lock([]byte("x")); err == nil {
		t.Fatal("lock must fail")
	}
	if err := h.client.Unlock([]byte("x")); err == nil {
		t.Fatal("unlock must fail")
	}
}

// blockingSigner waits until the request context ends, like a broker
// waiting for a phone that never answers.
type blockingSigner struct {
	started chan struct{}
	cause   chan error
}

func (b *blockingSigner) Sign(ctx context.Context, _, _ []byte, _ uint32, _ *msg.SignContext) ([]byte, error) {
	b.started <- struct{}{}
	<-ctx.Done()
	b.cause <- context.Cause(ctx)
	return nil, context.Cause(ctx)
}

func rawRequest(payload []byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(payload))), payload...)
}

func signRequestMsg(keyBlob, data []byte) []byte {
	return rawRequest(append([]byte{13}, ssh.Marshal(struct {
		Key   []byte
		Data  []byte
		Flags uint32
	}{keyBlob, data, 0})...))
}

func TestClientDisconnectCancelsSign(t *testing.T) {
	bs := &blockingSigner{started: make(chan struct{}, 1), cause: make(chan error, 1)}
	srv := &Server{Keys: fakeKeys{}, Signer: bs, PeerInfo: func(net.Conn) *msg.Process { return nil }}
	a, b := net.Pipe()
	done := make(chan struct{})
	go func() { srv.ServeConn(context.Background(), b); close(done) }()

	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	x963, _ := k.PublicKey.Bytes()
	if _, err := a.Write(signRequestMsg(sshwire.PublicKeyBlob(x963), []byte("data"))); err != nil {
		t.Fatal(err)
	}
	<-bs.started
	start := time.Now()
	a.Close() // client hangs up while the request is pending
	select {
	case cause := <-bs.cause:
		if !errors.Is(cause, broker.ErrClientDisconnected) {
			t.Fatalf("cause %v", cause)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("sign was not cancelled after the client disconnected")
	}
	if time.Since(start) > time.Second {
		t.Fatal("cancellation too slow")
	}
	<-done
}

func TestPipelinedRequestsAreServedInOrder(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	x963, _ := k.PublicKey.Bytes()
	blob := sshwire.PublicKeyBlob(x963)
	signer := &fakeSigner{key: k}
	srv := &Server{Keys: fakeKeys{phones: []store.Phone{{Name: "p", Keys: []store.Key{{Name: "k", Blob: blob}}}}},
		Signer: signer, PeerInfo: func(net.Conn) *msg.Process { return nil }}
	a, b := net.Pipe()
	defer a.Close()
	go srv.ServeConn(context.Background(), b)

	// sign, then list, written in one go before reading anything.
	req := append(signRequestMsg(blob, []byte("first")), rawRequest([]byte{11})...)
	go func() { _, _ = a.Write(req) }()

	read := func() []byte {
		var n [4]byte
		if _, err := io.ReadFull(a, n[:]); err != nil {
			t.Fatal(err)
		}
		body := make([]byte, binary.BigEndian.Uint32(n[:]))
		if _, err := io.ReadFull(a, body); err != nil {
			t.Fatal(err)
		}
		return body
	}
	if r := read(); r[0] != 14 { // SSH_AGENT_SIGN_RESPONSE
		t.Fatalf("first response type %d", r[0])
	}
	if r := read(); r[0] != 12 { // SSH_AGENT_IDENTITIES_ANSWER
		t.Fatalf("second response type %d", r[0])
	}
}

type mldsaSigner struct{ k *mldsa.PrivateKey }

func (m mldsaSigner) Sign(_ context.Context, keyBlob, data []byte, _ uint32, _ *msg.SignContext) ([]byte, error) {
	if string(keyBlob) != string(sshwire.MLDSA87PublicKeyBlob(m.k.PublicKey().Bytes())) {
		return nil, errors.New("wrong key")
	}
	sig, err := m.k.Sign(nil, data, nil)
	if err != nil {
		return nil, err
	}
	return sshwire.MLDSA87SignatureBlob(sig), nil
}

// x/crypto's agent server keeps unknown key formats as {Format, Blob}, so
// ssh-mldsa-87 passes through List and Sign untouched.
func TestMLDSAKeyListAndSign(t *testing.T) {
	k, _ := mldsa.GenerateKey(mldsa.MLDSA87())
	blob := sshwire.MLDSA87PublicKeyBlob(k.PublicKey().Bytes())
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	x963, _ := ek.PublicKey.Bytes()
	srv := &Server{
		Keys: fakeKeys{phones: []store.Phone{{Name: "iPhone", Keys: []store.Key{
			{Name: "Everyday", Blob: sshwire.PublicKeyBlob(x963)},
			{Name: "PQ", Blob: blob},
		}}}},
		Signer: mldsaSigner{k}, PeerInfo: func(net.Conn) *msg.Process { return nil },
	}
	a, b := net.Pipe()
	defer a.Close()
	go srv.ServeConn(context.Background(), b)
	client := agent.NewClient(a)

	keys, err := client.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 2 || keys[1].Format != sshwire.MLDSA87Algorithm || !bytes.Equal(keys[1].Blob, blob) ||
		keys[1].Comment != "PQ (silo: iPhone)" || keys[0].Format != sshwire.KeyAlgorithm {
		t.Fatalf("keys %+v", keys)
	}
	data := sshwire.UserAuthData(make([]byte, 32), "git", false, blob, nil)
	sig, err := client.Sign(keys[1], data)
	if err != nil {
		t.Fatal(err)
	}
	if sig.Format != sshwire.MLDSA87Algorithm || len(sig.Blob) != sshwire.MLDSA87SignatureSize {
		t.Fatalf("sig format %q len %d", sig.Format, len(sig.Blob))
	}
	pub, err := ssh.ParsePublicKey(blob)
	if err != nil {
		t.Fatal(err)
	}
	if err := pub.Verify(data, sig); err != nil {
		t.Fatalf("x/crypto verify: %v", err)
	}
}

func TestSoftwareKeyComment(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	blob, _ := sshwire.PublicKeyBlobFor(&k.PublicKey)
	srv := &Server{
		Keys: fakeKeys{phones: []store.Phone{{Name: "iPhone", Keys: []store.Key{
			{Name: "Legacy", Blob: blob, Storage: msg.StorageSoftware},
		}}}},
		Signer: &fakeSigner{}, PeerInfo: func(net.Conn) *msg.Process { return nil },
	}
	a, b := net.Pipe()
	defer a.Close()
	go srv.ServeConn(context.Background(), b)
	keys, err := agent.NewClient(a).List()
	if err != nil || len(keys) != 1 || keys[0].Comment != "Legacy (silo: iPhone, software key)" || keys[0].Format != sshwire.KeyECDSA384 {
		t.Fatalf("%+v %v", keys, err)
	}
}

func TestRunActionExtension(t *testing.T) {
	h := newHarness(t)
	// No RunAction: the extension is unsupported.
	if _, err := h.client.Extension(ExtRunAction, ssh.Marshal(struct{ Name string }{"x"})); !errors.Is(err, agent.ErrExtensionUnsupported) {
		t.Fatalf("err = %v", err)
	}

	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	var gotName string
	var gotCaller *msg.Process
	srv := &Server{Keys: fakeKeys{}, Signer: &fakeSigner{key: k},
		PeerInfo: func(net.Conn) *msg.Process {
			return &msg.Process{PID: 7, Name: "silo-agent", Chain: []string{"silo-agent", "claude"}}
		},
		RunAction: func(_ context.Context, name string, caller *msg.Process) []byte {
			gotName, gotCaller = name, caller
			return []byte(`{"exit":0}`)
		}}
	a, b := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { srv.ServeConn(ctx, b); close(done) }()
	t.Cleanup(func() { cancel(); a.Close(); <-done })

	res, err := RunAction(a, "prod-pull")
	if err != nil {
		t.Fatal(err)
	}
	if string(res) != `{"exit":0}` || gotName != "prod-pull" || gotCaller == nil || gotCaller.Chain[1] != "claude" {
		t.Fatalf("res %s name %q caller %+v", res, gotName, gotCaller)
	}
}
