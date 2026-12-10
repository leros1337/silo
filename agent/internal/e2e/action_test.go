package e2e

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/leros1337/silo/agent/internal/actions"
	"github.com/leros1337/silo/agent/internal/config"
	"github.com/leros1337/silo/agent/internal/sshagent"
	"github.com/leros1337/silo/agent/internal/testphone"
	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/sshwire"
)

// execServer is an SSH server that accepts one key and records the
// commands it is asked to run.
type execServer struct {
	addr    string
	hostKey ssh.PublicKey
	mu      sync.Mutex
	execs   []string // "user: command"
}

func startExecServer(t *testing.T, accept []byte) *execServer {
	t.Helper()
	_, hk, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, _ := ssh.NewSignerFromKey(hk)
	s := &execServer{hostKey: hostSigner.PublicKey()}
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if bytes.Equal(key.Marshal(), accept) {
			return nil, nil
		}
		return nil, errKeyRejected
	}}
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

type rejected struct{}

func (rejected) Error() string { return "key not authorised" }

var errKeyRejected = rejected{}

func (s *execServer) serve(c net.Conn, cfg *ssh.ServerConfig) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	conn, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	defer conn.Close()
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
				if r.Type != "exec" {
					_ = r.Reply(false, nil)
					continue
				}
				var p struct{ Command string }
				_ = ssh.Unmarshal(r.Payload, &p)
				s.mu.Lock()
				s.execs = append(s.execs, conn.User()+": "+p.Command)
				s.mu.Unlock()
				_ = r.Reply(true, nil)
				status := uint32(0)
				if svc, repo, ok := gitService(p.Command); ok {
					// Serve git over this channel, as sshd + git-shell would.
					cmd := exec.Command("git", svc, repo)
					cmd.Stdin, cmd.Stdout, cmd.Stderr = ch, ch, ch.Stderr()
					if err := cmd.Run(); err != nil {
						status = 1
					}
					_ = ch.CloseWrite()
				} else {
					_, _ = ch.Write([]byte("ran: " + p.Command + "\n"))
				}
				_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
				return
			}
		}()
	}
}

func (s *execServer) ran() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.execs...)
}

// actionRig: a paired phone that records sign requests, an SSH server that
// accepts its key, and an action pointing at that server.
type actionRig struct {
	*env
	srv    *execServer
	mu     sync.Mutex
	reqs   []msg.SignRequest
	answer testphone.Decision
}

func newActionRig(t *testing.T) *actionRig {
	t.Helper()
	sshBin, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("ssh not on PATH")
	}
	sshBin, _ = filepath.Abs(sshBin)
	e := start(t, 20*time.Second, directPush, "")
	e.phone.Features = []string{msg.FeatureAction}
	e.pair()
	r := &actionRig{env: e, answer: testphone.Approve}
	e.phone.Decide = func(req msg.SignRequest) testphone.Decision {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.reqs = append(r.reqs, req)
		return r.answer
	}
	r.srv = startExecServer(t, e.phone.KeyBlob())
	host, portS, _ := net.SplitHostPort(r.srv.addr)
	port, _ := strconv.Atoi(portS)
	a := actions.Action{Name: "say-hello", Via: actions.ViaSSH, Host: "testbox", Hostname: host, Port: port, User: "deploy",
		HostKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(r.srv.hostKey))),
		Argv:    []string{"echo", "hello world"}, Key: e.phone.KeyBlob(), SSH: sshBin,
		// A stuck ssh ends as a result carrying its stderr, not a test timeout.
		Timeout: config.Duration(30 * time.Second)}
	if err := (&actions.Store{Path: config.Paths{Dir: e.dir}.Actions()}).Add(a); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *actionRig) requests() []msg.SignRequest {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]msg.SignRequest(nil), r.reqs...)
}

func (r *actionRig) run(t *testing.T, name string) actions.Result {
	t.Helper()
	c := dialAgent(t, r.sock)
	defer c.Close()
	raw, err := sshagent.RunAction(c, name)
	if err != nil {
		t.Fatal(err)
	}
	var res actions.Result
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatal(err)
	}
	return res
}

// The command runs over the real ssh client, after one approved login whose
// sign request carries the action, and whose signed data names the user and
// the host key the action pinned (what the phone cross-checks).
func TestActionRunsOverOpenSSHAfterApproval(t *testing.T) {
	r := newActionRig(t)
	res := r.run(t, "say-hello")
	if res.Exit != 0 || res.Logins != 1 || !strings.Contains(string(res.Output), "ran: echo 'hello world'") {
		t.Fatalf("%+v\n%s", res, res.Output)
	}
	if ran := r.srv.ran(); len(ran) != 1 || ran[0] != "deploy: echo 'hello world'" {
		t.Fatalf("server ran %q", ran)
	}
	reqs := r.requests()
	if len(reqs) != 1 {
		t.Fatalf("%d sign requests", len(reqs))
	}
	act := reqs[0].Ctx.Action
	if act == nil || act.Name != "say-hello" || act.Host != "testbox" || act.User != "deploy" ||
		strings.Join(act.Argv, "|") != "echo|hello world" || act.HostKey != ssh.FingerprintSHA256(r.srv.hostKey) {
		t.Fatalf("ctx.action %+v", act)
	}
	if act.Caller == nil || act.Caller.PID == 0 {
		t.Fatalf("caller %+v", act.Caller)
	}
	cl := sshwire.Classify(reqs[0].Data)
	if cl.Kind != sshwire.KindUserAuth || cl.User != act.User {
		t.Fatalf("signed data %+v", cl)
	}
	hk := []byte(cl.HostKey)
	if len(hk) == 0 && reqs[0].Ctx.SessionBind != nil {
		hk = reqs[0].Ctx.SessionBind.HostKey
	}
	pk, err := ssh.ParsePublicKey(hk)
	if err != nil || ssh.FingerprintSHA256(pk) != act.HostKey {
		t.Fatalf("host key in the signed data does not match the action: %v", err)
	}
}

// Denied on the phone: no login, so the server never runs the command, and
// ssh can't fall back to another key.
func TestDeniedActionNeverRuns(t *testing.T) {
	r := newActionRig(t)
	r.answer = testphone.Deny
	res := r.run(t, "say-hello")
	if res.Exit == 0 {
		t.Fatalf("denied action succeeded: %+v\n%s", res, res.Output)
	}
	if ran := r.srv.ran(); len(ran) != 0 {
		t.Fatalf("server ran %q after a denial", ran)
	}
	if len(r.requests()) != 1 {
		t.Fatalf("%d sign requests", len(r.requests()))
	}
}

// A server presenting another host key than the pinned one: ssh stops before
// any login, and the phone is never asked.
func TestActionRefusesAnotherHostKey(t *testing.T) {
	r := newActionRig(t)
	st := &actions.Store{Path: config.Paths{Dir: r.dir}.Actions()}
	a, _, _ := st.Get("say-hello")
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	os, _ := ssh.NewSignerFromKey(other)
	a.Name, a.HostKey = "wrong-host", strings.TrimSpace(string(ssh.MarshalAuthorizedKey(os.PublicKey())))
	if err := st.Add(a); err != nil {
		t.Fatal(err)
	}
	res := r.run(t, "wrong-host")
	if res.Exit == 0 || len(r.requests()) != 0 || len(r.srv.ran()) != 0 {
		t.Fatalf("%+v requests %d ran %q\n%s", res, len(r.requests()), r.srv.ran(), res.Output)
	}
}

// A login through the agent's normal socket never carries an action.
func TestNormalSocketNeverCarriesAnAction(t *testing.T) {
	r := newActionRig(t)
	sshBin, _ := exec.LookPath("ssh")
	host, port, _ := net.SplitHostPort(r.srv.addr)
	// Forward slashes: Win32-OpenSSH reads `\\` in an option value as an escape.
	cmd := exec.Command(sshBin, "-F", "none", "-n", "-p", port, "-o", "StrictHostKeyChecking=no",
		"-o", "UserKnownHostsFile="+filepath.ToSlash(os.DevNull), "-o", "BatchMode=yes", "-o", "LogLevel=ERROR",
		"-o", "IdentityAgent="+filepath.ToSlash(r.sock), "deploy@"+host, "echo hi")
	cmd.Env = append(cmd.Environ(), "HOME="+shortTempDir(t), "SSH_AUTH_SOCK="+r.sock)
	// A file, not a pipe: Win32-OpenSSH never exits after closing a piped stdout.
	outF, err := os.Create(filepath.Join(t.TempDir(), "out"))
	if err != nil {
		t.Fatal(err)
	}
	defer outF.Close()
	cmd.Stdout, cmd.Stderr = outF, outF
	if err := cmd.Run(); err != nil {
		out, _ := os.ReadFile(outF.Name())
		t.Fatalf("ssh: %v\n%s", err, out)
	}
	reqs := r.requests()
	if len(reqs) != 1 || reqs[0].Ctx == nil || reqs[0].Ctx.Action != nil {
		t.Fatalf("plain login: %+v", reqs)
	}
}

// gitService parses "git-upload-pack '/path'" (and receive-pack).
func gitService(command string) (svc, repo string, ok bool) {
	for _, name := range []string{"git-upload-pack", "git-receive-pack"} {
		if rest, found := strings.CutPrefix(command, name+" "); found {
			repo = strings.Trim(rest, "'")
			if len(repo) > 3 && repo[0] == '/' && repo[2] == ':' { // "/C:/..." on Windows
				repo = repo[1:]
			}
			return strings.TrimPrefix(name, "git-"), repo, true
		}
	}
	return "", "", false
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(cmd.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %q: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// git pull in a local repository whose origin is an SSH remote: one approved
// login carrying the action, and the new commit arrives.
func TestGitActionPullsOverSSH(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not on PATH")
	}
	r := newActionRig(t)
	root := shortTempDir(t)
	bare, work, other := filepath.Join(root, "bare.git"), filepath.Join(root, "work"), filepath.Join(root, "other")
	git(t, root, "init", "-q", "--bare", "-b", "main", bare)
	git(t, root, "clone", "-q", bare, other)
	git(t, other, "commit", "-q", "--allow-empty", "-m", "first")
	git(t, other, "push", "-q", "origin", "HEAD:main")
	git(t, root, "clone", "-q", bare, work)
	host, port, _ := net.SplitHostPort(r.srv.addr)
	url := filepath.ToSlash(bare)
	if !strings.HasPrefix(url, "/") {
		url = "/" + url // Windows: ssh://host:port/C:/...
	}
	git(t, work, "remote", "set-url", "origin", "ssh://deploy@"+host+":"+port+url)
	git(t, other, "commit", "-q", "--allow-empty", "-m", "second")
	git(t, other, "push", "-q", "origin", "HEAD:main")
	want := git(t, other, "rev-parse", "HEAD")

	st := &actions.Store{Path: config.Paths{Dir: r.dir}.Actions()}
	a, _, _ := st.Get("say-hello")
	gitBin, _ := exec.LookPath("git")
	gitBin, _ = filepath.Abs(gitBin)
	a.Name, a.Via, a.Host, a.Dir, a.Git = "work-pull", actions.ViaGit, host, work, gitBin
	a.Argv = []string{"git", "pull", "--ff-only", "-q", "origin", "main"}
	if err := st.Add(a); err != nil {
		t.Fatal(err)
	}
	res := r.run(t, "work-pull")
	if res.Exit != 0 {
		t.Fatalf("%+v\n%s", res, res.Output)
	}
	if got := git(t, work, "rev-parse", "HEAD"); got != want {
		t.Fatalf("HEAD %s, want %s", got, want)
	}
	reqs := r.requests()
	if len(reqs) != 1 || reqs[0].Ctx.Action == nil || reqs[0].Ctx.Action.Via != msg.ActionViaGit || reqs[0].Ctx.Action.Dir != work {
		t.Fatalf("sign requests %+v", reqs)
	}
	if ran := r.srv.ran(); len(ran) != 1 || !strings.HasPrefix(ran[0], "deploy: git-upload-pack ") {
		t.Fatalf("server ran %q", ran)
	}
}
