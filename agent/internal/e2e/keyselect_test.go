package e2e

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"github.com/leros1337/silo/agent/internal/listener"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/leros1337/silo/agent/internal/testphone"
	"github.com/leros1337/silo/proto/go/msg"
)

// sshServer is an in-process SSH server for the key-selection tests. Like
// OpenSSH's sshd it counts every rejected key offer (including
// signature-less queries) toward maxTries; once reached, it rejects
// everything. (x/crypto's own server does not count rejected queries.)
type sshServer struct {
	addr     string
	accepted map[string]bool // marshalled public keys the server accepts
	maxTries int

	mu       sync.Mutex
	offered  []string       // every key offered, in order (marshalled)
	rejected map[string]int // per connection session id
	logins   int
}

func startSSHServer(t *testing.T, maxTries int, accept ...[]byte) *sshServer {
	t.Helper()
	s := &sshServer{accepted: map[string]bool{}, maxTries: maxTries, rejected: map[string]int{}}
	for _, k := range accept {
		s.accepted[string(k)] = true
	}
	_, hk, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, _ := ssh.NewSignerFromKey(hk)
	cfg := &ssh.ServerConfig{
		MaxAuthTries: maxTries,
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.offered = append(s.offered, string(key.Marshal()))
			sid := string(c.SessionID())
			if s.maxTries > 0 && s.rejected[sid] >= s.maxTries {
				return nil, errors.New("too many authentication failures")
			}
			if s.accepted[string(key.Marshal())] {
				return nil, nil
			}
			s.rejected[sid]++
			return nil, errors.New("key not authorised")
		},
	}
	cfg.AddHostKey(hostSigner)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	s.addr = l.Addr().String()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go s.serve(c, cfg)
		}
	}()
	return s
}

func (s *sshServer) serve(c net.Conn, cfg *ssh.ServerConfig) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	conn, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	defer conn.Close()
	s.mu.Lock()
	s.logins++
	s.mu.Unlock()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.UnknownChannelType, "no")
			continue
		}
		ch, creqs, err := nc.Accept()
		if err != nil {
			return
		}
		go func() {
			defer ch.Close()
			for r := range creqs {
				switch r.Type {
				case "exec", "shell":
					_ = r.Reply(true, nil)
					_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
					return
				default:
					_ = r.Reply(false, nil)
				}
			}
		}()
	}
}

func (s *sshServer) offeredKeys() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.offered...)
}

func (s *sshServer) port() string { _, p, _ := net.SplitHostPort(s.addr); return p }

// signRecorder records which keys the phone was asked to sign with.
type signRecorder struct {
	mu   sync.Mutex
	keys [][]byte
}

func (r *signRecorder) decide(req msg.SignRequest) testphone.Decision {
	r.mu.Lock()
	r.keys = append(r.keys, append([]byte(nil), req.Key...))
	r.mu.Unlock()
	return testphone.Approve
}

func (r *signRecorder) signed() [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([][]byte(nil), r.keys...)
}

// keyRig is a paired phone with keys named in order, plus a sign recorder.
type keyRig struct {
	*env
	rec  *signRecorder
	keys map[string]*testphone.Key
}

// newKeyRig pairs a phone whose keys, in order, are the given names.
func newKeyRig(t *testing.T, names ...string) *keyRig {
	t.Helper()
	e := start(t, 20*time.Second, directPush, "")
	r := &keyRig{env: e, rec: &signRecorder{}, keys: map[string]*testphone.Key{}}
	e.phone.Keys[0].Name = names[0]
	r.keys[names[0]] = e.phone.Keys[0]
	for _, n := range names[1:] {
		k, err := e.phone.AddKey(n, msg.PolicyUserPresence)
		if err != nil {
			t.Fatal(err)
		}
		r.keys[n] = k
	}
	e.pair()
	e.phone.Decide = r.rec.decide
	return r
}

func (r *keyRig) blob(name string) []byte { return r.keys[name].Blob() }

// loginXCrypto logs in with the x/crypto client using the agent.
func (r *keyRig) loginXCrypto(s *sshServer) error {
	c, err := listener.Dial(r.sock, 5*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	ag := agent.NewClient(c)
	cfg := &ssh.ClientConfig{User: "git", Auth: []ssh.AuthMethod{ssh.PublicKeysCallback(ag.Signers)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 10 * time.Second}
	conn, err := ssh.Dial("tcp", s.addr, cfg)
	if err != nil {
		return err
	}
	defer conn.Close()
	sess, err := conn.NewSession()
	if err != nil {
		return err
	}
	defer sess.Close()
	return sess.Run("exit 0")
}

// loginOpenSSH runs the real ssh binary against the test server.
func (r *keyRig) loginOpenSSH(t *testing.T, s *sshServer, extra ...string) ([]byte, error) {
	t.Helper()
	skipOpenSSHOnWindows(t)
	sshBin, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("ssh not on PATH")
	}
	home := shortTempDir(t) // keep the user's ~/.ssh out of it
	args := []string{"-F", "/dev/null", "-p", s.port(),
		"-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "BatchMode=yes",
		"-o", "LogLevel=ERROR", "-o", "ConnectTimeout=10"}
	args = append(args, extra...)
	args = append(args, "git@127.0.0.1", "exit 0")
	cmd := exec.Command(sshBin, args...)
	cmd.Env = append(os.Environ(), "SSH_AUTH_SOCK="+r.sock, "HOME="+home)
	return cmd.CombinedOutput()
}

func (r *keyRig) assertSignedOnly(t *testing.T, names ...string) {
	t.Helper()
	got := r.rec.signed()
	if len(got) != len(names) {
		t.Fatalf("phone saw %d sign requests, want %d (%v)", len(got), len(names), names)
	}
	for i, n := range names {
		if !bytes.Equal(got[i], r.blob(n)) {
			t.Fatalf("sign request %d was not for key %s", i, n)
		}
	}
}

// 1. A rejected, B accepted, x/crypto client: one sign request, for B.
func TestKeySelectionQueryBeforeSign(t *testing.T) {
	r := newKeyRig(t, "A", "B")
	s := startSSHServer(t, 6, r.blob("B"))
	if err := r.loginXCrypto(s); err != nil {
		t.Fatalf("login: %v", err)
	}
	r.assertSignedOnly(t, "B")
	if off := s.offeredKeys(); len(off) < 2 || off[0] != string(r.blob("A")) {
		t.Fatalf("A should have been offered (queried) first: %d offers", len(off))
	}
}

// 2. The same with the real OpenSSH client.
func TestKeySelectionQueryBeforeSignOpenSSH(t *testing.T) {
	r := newKeyRig(t, "A", "B")
	s := startSSHServer(t, 6, r.blob("B"))
	if out, err := r.loginOpenSSH(t, s, "-o", "IdentityFile=/dev/null"); err != nil {
		t.Fatalf("ssh: %v\n%s", err, out)
	}
	r.assertSignedOnly(t, "B")
}

// 3. Accepted key first: still exactly one request, for it.
func TestKeySelectionAcceptedFirst(t *testing.T) {
	r := newKeyRig(t, "B", "A")
	s := startSSHServer(t, 6, r.blob("B"))
	if err := r.loginXCrypto(s); err != nil {
		t.Fatalf("login: %v", err)
	}
	r.assertSignedOnly(t, "B")
}

// 4. Both accepted: the first in List order wins; List order = phone key
// order, stable across store reloads and phone_update.
func TestKeySelectionListOrder(t *testing.T) {
	r := newKeyRig(t, "first", "second", "third")
	listNames := func() []string {
		c := dialAgent(t, r.sock)
		defer c.Close()
		keys, err := agent.NewClient(c).List()
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, k := range keys {
			names = append(names, strings.Fields(k.Comment)[0])
		}
		return names
	}
	want := []string{"first", "second", "third"}
	if got := listNames(); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("List order %v, want the phone's key order %v", got, want)
	}
	if err := r.d.Store().Reload(); err != nil {
		t.Fatal(err)
	}
	up, _ := r.phone.PhoneUpdate(r.d.Identity().ID())
	if _, code, _ := testphone.Deliver(t.Context(), []string{r.inbox}, "", "", false, up); code != 202 {
		t.Fatalf("phone_update: %d", code)
	}
	if got := listNames(); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("List order changed after reload: %v", got)
	}
	s := startSSHServer(t, 6, r.blob("second"), r.blob("first"), r.blob("third"))
	if err := r.loginXCrypto(s); err != nil {
		t.Fatalf("login: %v", err)
	}
	r.assertSignedOnly(t, "first")
}

// 5. IdentitiesOnly + IdentityFile <B.pub>: only B is offered and signed.
func TestKeySelectionPinnedWithIdentitiesOnly(t *testing.T) {
	r := newKeyRig(t, "A", "B")
	s := startSSHServer(t, 6, r.blob("A"), r.blob("B")) // both would work
	pub, _ := ssh.ParsePublicKey(r.blob("B"))
	pubFile := filepath.Join(shortTempDir(t), "B.pub")
	if err := os.WriteFile(pubFile, ssh.MarshalAuthorizedKey(pub), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := r.loginOpenSSH(t, s, "-o", "IdentitiesOnly=yes", "-o", "IdentityFile="+pubFile); err != nil {
		t.Fatalf("ssh: %v\n%s", err, out)
	}
	for _, k := range s.offeredKeys() {
		if k == string(r.blob("A")) {
			t.Fatal("A was offered despite IdentitiesOnly")
		}
	}
	r.assertSignedOnly(t, "B")
}

// 6. Too many rejected keys before the accepted one: MaxAuthTries ends the
// login and the phone never sees a sign request.
func TestKeySelectionMaxAuthTries(t *testing.T) {
	r := newKeyRig(t, "A1", "A2", "A3", "B")
	s := startSSHServer(t, 2, r.blob("B"))
	err := r.loginXCrypto(s)
	if err == nil || (!strings.Contains(err.Error(), "too many authentication failures") && !strings.Contains(err.Error(), "unable to authenticate")) {
		t.Fatalf("login should fail: %v", err)
	}
	r.assertSignedOnly(t)

	// Same with OpenSSH.
	out, err := r.loginOpenSSH(t, s, "-o", "IdentityFile=/dev/null")
	if err == nil {
		t.Fatalf("ssh should fail:\n%s", out)
	}
	if lo := strings.ToLower(string(out)); !strings.Contains(lo, "permission denied") && !strings.Contains(lo, "too many authentication failures") {
		t.Fatalf("unexpected ssh output: %s", out)
	}
	r.assertSignedOnly(t)
}
