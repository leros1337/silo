package e2e

import (
	"context"
	"fmt"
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

	"github.com/leros1337/silo/agent/internal/config"
	"github.com/leros1337/silo/agent/internal/fakerelay"
	"github.com/leros1337/silo/agent/internal/testphone"
	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/proto"
	"github.com/leros1337/silo/proto/go/sshwire"
)

// relayed runs the production push path: the daemon's own pusher talks to a
// fake relay; inline pushes and fetch pushes are handed to the test phone.
type relayed struct {
	*env
	fr      *fakerelay.Relay
	srv     *httptest.Server
	url     string
	revokes int // pair_revoke pushes the phone received

	mu              sync.Mutex
	inline          int
	fetches         int
	fetchedAt       []string
	noticeEndpoints [][]string // where each fetched envelope came from
	movesDone       chan error // one per relay_update the phone finished (§4.6)
	relayOnly       bool       // the phone answers through the relays only
	answeredVia     []string   // where each answer was delivered
}

func startRelayed(t *testing.T, mods ...func(*config.Config)) *relayed {
	t.Helper()
	return startRelayedWith(t, fakerelay.Options{}, mods...)
}

func startRelayedWith(t *testing.T, o fakerelay.Options, mods ...func(*config.Config)) *relayed {
	t.Helper()
	r := &relayed{fr: fakerelay.New(o), movesDone: make(chan error, 8)}
	answer := func(resp *proto.Envelope, req msg.SignRequest, from string) {
		if resp == nil {
			return
		}
		d := r.phone.Desktop(from)
		eps := req.Reply.Endpoints
		r.mu.Lock()
		if r.relayOnly {
			eps = nil // answer through the relays, not the inbox
		}
		r.mu.Unlock()
		via, code, err := testphone.DeliverVia(context.Background(), eps, d.RelayList(), d.ID, req.Reply.Relay, resp)
		if err != nil || code != http.StatusAccepted {
			t.Errorf("deliver: %d %v", code, err)
		}
		r.mu.Lock()
		r.answeredVia = append(r.answeredVia, via)
		r.mu.Unlock()
	}
	r.fr.OnPush = func(_, _ string, envl *proto.Envelope) error {
		if envl.Kind == proto.KindPairAck {
			r.recordAck(envl)
			return nil
		}
		if envl.Kind == proto.KindRelayUpdate {
			// The app: apply the record change, then register at the new
			// relay and answer with phone_update.
			m, err := r.phone.HandleRelayUpdate(envl)
			if err != nil {
				return err
			}
			go func() {
				_, code, err := r.phone.FinishRelayMove(context.Background(), m)
				if err == nil && code != http.StatusAccepted {
					err = fmt.Errorf("phone_update: HTTP %d", code)
				}
				r.movesDone <- err
			}()
			return nil
		}
		if envl.Kind == proto.KindPairRevoke {
			r.mu.Lock()
			r.revokes++
			r.mu.Unlock()
			if err := r.phone.HandlePairRevoke(envl); err != nil {
				t.Errorf("pair_revoke: %v", err)
			}
			return nil
		}
		r.mu.Lock()
		r.inline++
		r.mu.Unlock()
		go func() {
			resp, req, err := r.phone.HandleSignRequest(envl)
			if err != nil {
				t.Errorf("phone: %v", err)
				return
			}
			answer(resp, req, envl.From)
		}()
		return nil
	}
	r.fr.OnFetch = func(_, _ string, f msg.Fetch) error {
		r.mu.Lock()
		r.fetches++
		r.noticeEndpoints = append(r.noticeEndpoints, f.Endpoints)
		r.mu.Unlock()
		go func() {
			resp, req, via, err := r.phone.HandleFetch(context.Background(), f)
			if err != nil {
				t.Errorf("phone fetch: %v", err)
				return
			}
			r.mu.Lock()
			r.fetchedAt = append(r.fetchedAt, via)
			r.mu.Unlock()
			answer(resp, req, f.From)
		}()
		return nil
	}
	srv := httptest.NewServer(r.fr)
	r.srv, r.url = srv, srv.URL
	t.Cleanup(srv.Close)
	r.env = start(t, 10*time.Second, nil, srv.URL, mods...)
	if err := r.phone.Register(context.Background(), srv.URL); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *relayed) connected(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := r.fr.WaitConnected(ctx, r.d.Identity().ID()); err != nil {
		t.Fatal(err)
	}
}

func (r *relayed) counts() (int, int, []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.inline, r.fetches, append([]string(nil), r.fetchedAt...)
}

func mldsaPub(t *testing.T, k *testphone.Key) ssh.PublicKey {
	t.Helper()
	pub, err := ssh.ParsePublicKey(k.Blob())
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func TestMLDSASignViaFetchUsesRelayStash(t *testing.T) {
	r := startRelayed(t)
	k, err := r.phone.AddMLDSAKey("PQ", msg.PolicyBiometry)
	if err != nil {
		t.Fatal(err)
	}
	r.pair()
	r.connected(t)
	c, closeFn := r.client()
	defer closeFn()

	keys, err := c.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 2 || keys[1].Format != sshwire.MLDSA87Algorithm || keys[1].Comment != "PQ (silo: Test iPhone)" {
		t.Fatalf("keys %+v", keys)
	}
	pub := mldsaPub(t, k)
	// A userauth request with the 2.6 KB key inside: far over the APNs limit.
	data := sshwire.UserAuthData(make([]byte, 32), "git", false, k.Blob(), nil)
	sig, err := c.Sign(pub, data)
	if err != nil {
		t.Fatal(err)
	}
	if err := pub.Verify(data, sig); err != nil {
		t.Fatalf("x/crypto verify: %v", err)
	}
	inline, fetches, at := r.counts()
	if inline != 0 || fetches != 1 || len(at) != 1 || !strings.Contains(at[0], "/stash/") {
		t.Fatalf("inline=%d fetches=%d via=%v (want the relay stash)", inline, fetches, at)
	}
	// The unencrypted fetch notice must not name this desktop's endpoints.
	if eps := r.lastNoticeEndpoints(); len(eps) != 0 {
		t.Fatalf("fetch notice leaked endpoints %v", eps)
	}
	// The outbox entry is gone with the request.
	if r.d.Pending() != 0 {
		t.Fatal("pending left")
	}
}

func TestMLDSASignViaRelayStashWhenEndpointsUnreachable(t *testing.T) {
	r := startRelayed(t, func(c *config.Config) { c.Endpoints = []string{"http://127.0.0.1:1"} })
	k, _ := r.phone.AddMLDSAKey("PQ", msg.PolicyPresence)
	r.pairVia([]string{r.inbox}) // pair directly, then advertise an endpoint that does not answer
	r.connected(t)
	c, closeFn := r.client()
	defer closeFn()
	pub := mldsaPub(t, k)
	data := sshwire.UserAuthData(make([]byte, 32), "git", true, k.Blob(), r.phone.KeyBlob())
	sig, err := c.Sign(pub, data)
	if err != nil {
		t.Fatal(err)
	}
	if err := pub.Verify(data, sig); err != nil {
		t.Fatal(err)
	}
	_, fetches, at := r.counts()
	if fetches != 1 || len(at) != 1 || !strings.Contains(at[0], "/stash/") {
		t.Fatalf("fetches=%d via=%v (want the relay stash)", fetches, at)
	}
}

func TestP256StillUsesInlinePush(t *testing.T) {
	r := startRelayed(t)
	if _, err := r.phone.AddMLDSAKey("PQ", msg.PolicyBiometry); err != nil {
		t.Fatal(err)
	}
	r.pair()
	r.connected(t)
	c, closeFn := r.client()
	defer closeFn()
	data := sshwire.UserAuthData(make([]byte, 32), "git", false, r.phone.KeyBlob(), nil)
	sig, err := c.Sign(r.pub(), data)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.pub().Verify(data, sig); err != nil {
		t.Fatal(err)
	}
	if inline, fetches, _ := r.counts(); inline != 1 || fetches != 0 {
		t.Fatalf("inline=%d fetches=%d", inline, fetches)
	}
}

func TestForgedMLDSASignatureRejected(t *testing.T) {
	r := startRelayed(t)
	k, _ := r.phone.AddMLDSAKey("PQ", msg.PolicyBiometry)
	r.pair()
	r.connected(t)
	r.phone.Decide = func(msg.SignRequest) testphone.Decision { return testphone.BadSignature }
	c, closeFn := r.client()
	defer closeFn()
	if _, err := c.Sign(mldsaPub(t, k), []byte("SSHSIG-ish data")); err == nil {
		t.Fatal("forged ML-DSA signature accepted")
	}
	if _, fetches, _ := r.counts(); fetches != 1 {
		t.Fatalf("fetches=%d", fetches)
	}
}

// TestSSHKeygenMLDSA runs ssh-keygen -Y sign/verify with an ML-DSA-87 key
// once the local OpenSSH supports ssh-mldsa-87. OpenSSH 10.5 does not (it
// only ships ssh-mldsa44-ed25519@openssh.com), so this skips today.
func TestSSHKeygenMLDSA(t *testing.T) {
	skipOpenSSHOnWindows(t)
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen not on PATH")
	}
	if out, err := exec.Command("ssh", "-Q", "key").Output(); err != nil || !strings.Contains(string(out), sshwire.MLDSA87Algorithm+"\n") {
		t.Skip("local OpenSSH does not support ssh-mldsa-87")
	}
	r := startRelayed(t)
	k, _ := r.phone.AddMLDSAKey("PQ", msg.PolicyPresence)
	r.pair()
	r.connected(t)
	dir := shortTempDir(t)
	pubLine := string(ssh.MarshalAuthorizedKey(mldsaPub(t, k)))
	pubFile, msgFile, signers := filepath.Join(dir, "pq.pub"), filepath.Join(dir, "m.txt"), filepath.Join(dir, "allowed")
	_ = os.WriteFile(pubFile, []byte(pubLine), 0o600)
	_ = os.WriteFile(msgFile, []byte("post-quantum commit\n"), 0o600)
	_ = os.WriteFile(signers, []byte(`dev@example.com namespaces="git" `+pubLine), 0o600)
	sign := exec.Command(keygen, "-Y", "sign", "-n", "git", "-f", pubFile, msgFile)
	sign.Env = append(os.Environ(), "SSH_AUTH_SOCK="+r.sock)
	if out, err := sign.CombinedOutput(); err != nil {
		t.Fatalf("sign: %v\n%s", err, out)
	}
	in, _ := os.Open(msgFile)
	defer in.Close()
	verify := exec.Command(keygen, "-Y", "verify", "-f", signers, "-I", "dev@example.com", "-n", "git", "-s", msgFile+".sig")
	verify.Stdin = in
	if out, err := verify.CombinedOutput(); err != nil {
		t.Fatalf("verify: %v\n%s", err, out)
	}
}

func (r *relayed) lastNoticeEndpoints() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.noticeEndpoints) == 0 {
		return nil
	}
	return r.noticeEndpoints[len(r.noticeEndpoints)-1]
}

// TestFetchNoticeNamesEndpointsOnlyWhenStashFails: with the relay stash down,
// the outbox is the phone's only way to get a large request, so then (and
// only then) the notice carries the endpoints.
func TestFetchNoticeNamesEndpointsOnlyWhenStashFails(t *testing.T) {
	r := startRelayed(t)
	k, err := r.phone.AddMLDSAKey("PQ", msg.PolicyBiometry)
	if err != nil {
		t.Fatal(err)
	}
	r.pair()
	r.connected(t)
	r.fr.SetStashFailure(true)
	c, closeFn := r.client()
	defer closeFn()
	pub := mldsaPub(t, k)
	data := sshwire.UserAuthData(make([]byte, 32), "git", false, k.Blob(), nil)
	sig, err := c.Sign(pub, data)
	if err != nil {
		t.Fatal(err)
	}
	if err := pub.Verify(data, sig); err != nil {
		t.Fatal(err)
	}
	_, fetches, at := r.counts()
	if fetches != 1 || len(at) != 1 || at[0] != r.inbox {
		t.Fatalf("fetches=%d via=%v (want the outbox at %s)", fetches, at, r.inbox)
	}
	if eps := r.lastNoticeEndpoints(); len(eps) == 0 {
		t.Fatal("notice must name the endpoints when the stash failed")
	}
}
