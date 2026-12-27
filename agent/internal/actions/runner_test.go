package actions

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/leros1337/silo/agent/internal/config"
	"github.com/leros1337/silo/agent/internal/listener"
	"github.com/leros1337/silo/agent/internal/store"
	"github.com/leros1337/silo/proto/go/msg"
)

// The test binary doubles as the action's child process (in place of ssh).
func TestMain(m *testing.M) {
	if mode := os.Getenv("SILO_ACTIONS_CHILD"); mode != "" {
		os.Exit(child(mode))
	}
	os.Exit(m.Run())
}

func child(mode string) int {
	switch mode {
	case "sleep":
		time.Sleep(time.Minute)
		return 0
	case "sshlog": // ssh -E: its own messages go to the run's log, not stderr
		fmt.Println("remote output")
		_ = os.WriteFile(os.Getenv("SILO_SSH_LOG"), []byte("deploy@prod: Permission denied (publickey).\r\n"), 0o600)
		return 255
	case "tree", "orphan": // starts a grandchild that would outlive it
		exe, _ := os.Executable()
		g := exec.Command(exe, "-test.run=^$")
		g.Env = append(os.Environ(), "SILO_ACTIONS_CHILD=sleep")
		if err := g.Start(); err != nil {
			fmt.Println("grandchild:", err)
			return 9
		}
		fmt.Printf("grandchild %d\n", g.Process.Pid)
		if mode == "tree" {
			time.Sleep(time.Minute)
		}
		return 0
	case "cat": // stands in for ssh under SSHPipe
		_, _ = io.Copy(os.Stdout, os.Stdin)
		fmt.Fprint(os.Stderr, "remote stderr")
		return 7
	case "spam":
		chunk := strings.Repeat("x", 1023) + "\n"
		for range 100 {
			fmt.Print(chunk)
		}
		fmt.Print("THE END\n")
		return 3
	}
	c, err := listener.Dial(os.Getenv("SSH_AUTH_SOCK"), 5*time.Second)
	if err != nil {
		fmt.Println("dial:", err)
		return 9
	}
	defer c.Close()
	ag := agent.NewClient(c)
	keys, err := ag.List()
	if err != nil {
		fmt.Println("list:", err)
		return 8
	}
	fmt.Printf("keys %d\n", len(keys))
	var key ssh.PublicKey = keys[0]
	if mode == "otherkey" {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		key, _ = ssh.NewPublicKey(&k.PublicKey)
	}
	n, _ := strconv.Atoi(os.Getenv("SILO_SIGNS"))
	for i := range max(n, 1) {
		if _, err := ag.Sign(key, []byte("data")); err != nil {
			fmt.Printf("sign %d refused\n", i)
		} else {
			fmt.Printf("sign %d ok\n", i)
		}
	}
	if mode == "hold" {
		time.Sleep(2 * time.Second)
	}
	return 0
}

// fakeSigner signs with the phone key and records each request's context.
type fakeSigner struct {
	priv *ecdsa.PrivateKey
	mu   sync.Mutex
	got  []*msg.SignContext
}

func (f *fakeSigner) Sign(_ context.Context, _ []byte, data []byte, _ uint32, sc *msg.SignContext) ([]byte, error) {
	f.mu.Lock()
	f.got = append(f.got, sc)
	f.mu.Unlock()
	s, err := ssh.NewSignerFromKey(f.priv)
	if err != nil {
		return nil, err
	}
	sig, err := s.Sign(rand.Reader, data)
	if err != nil {
		return nil, err
	}
	return ssh.Marshal(sig), nil
}

func (f *fakeSigner) calls() []*msg.SignContext {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*msg.SignContext(nil), f.got...)
}

type fakeKeys []store.Phone

func (k fakeKeys) Phones() []store.Phone { return k }

func newRunner(t *testing.T, mode string, extraEnv ...string) (*Runner, Action, *fakeSigner) {
	t.Helper()
	priv, blob := userKey(t)
	_, other := userKey(t)
	a := sshAction(t)
	a.Key = blob
	sig := &fakeSigner{priv: priv}
	r := &Runner{
		Keys: fakeKeys{{ID: "phone1", Name: "iPhone", Keys: []store.Key{
			{Name: "other", Blob: other, Policy: msg.PolicyUserPresence},
			{Name: "deploy", Blob: blob, Policy: msg.PolicyUserPresence},
		}}},
		Signer: sig, Desktop: "mac-studio",
		Command: func(ctx context.Context, _ Action, p runPaths, env []string) *exec.Cmd {
			exe, _ := os.Executable()
			cmd := exec.CommandContext(ctx, exe, "-test.run=^$")
			cmd.Env = append(childEnv(env, "SSH_AUTH_SOCK="+p.Socket, "SILO_ACTIONS_CHILD="+mode, "SILO_SSH_LOG="+p.Log), extraEnv...)
			return cmd
		},
	}
	return r, a, sig
}

func TestRunAddsTheActionToItsLogin(t *testing.T) {
	r, a, sig := newRunner(t, "sign")
	caller := &msg.Process{PID: 42, Name: "claude"}
	res, err := r.Run(context.Background(), a, caller)
	if err != nil {
		t.Fatal(err)
	}
	out := string(res.Output)
	if res.Exit != 0 || res.Logins != 1 || !strings.Contains(out, "keys 1\n") || !strings.Contains(out, "sign 0 ok") {
		t.Fatalf("%+v %s", res, out)
	}
	calls := sig.calls()
	if len(calls) != 1 {
		t.Fatalf("%d sign calls", len(calls))
	}
	sc := calls[0]
	if sc.Action == nil || sc.Action.Name != "prod-pull" || sc.Action.Caller != caller || sc.Desktop != "mac-studio" {
		t.Fatalf("context: %+v", sc)
	}
	if sc.Process == nil || sc.Process.PID == os.Getpid() {
		t.Fatalf("process should be the child: %+v", sc.Process)
	}
}

// The command may connect before Run has recorded its pid.
func TestRunServesACommandThatConnectsAtOnce(t *testing.T) {
	r, a, sig := newRunner(t, "sign")
	r.onStart = func() { time.Sleep(500 * time.Millisecond) }
	res, err := r.Run(context.Background(), a, nil)
	if err != nil {
		t.Fatal(err)
	}
	if out := string(res.Output); res.Exit != 0 || !strings.Contains(out, "sign 0 ok") || len(sig.calls()) != 1 {
		t.Fatalf("%+v %s", res, out)
	}
}

func TestRunCapsLogins(t *testing.T) {
	r, a, sig := newRunner(t, "sign", "SILO_SIGNS=3")
	a.MaxLogins = 2
	res, err := r.Run(context.Background(), a, nil)
	if err != nil {
		t.Fatal(err)
	}
	out := string(res.Output)
	if !strings.Contains(out, "sign 1 ok") || !strings.Contains(out, "sign 2 refused") || len(sig.calls()) != 2 || res.Logins != 3 {
		t.Fatalf("%+v %s (calls %d)", res, out, len(sig.calls()))
	}
}

func TestRunRefusesOtherKeys(t *testing.T) {
	r, a, sig := newRunner(t, "otherkey")
	res, err := r.Run(context.Background(), a, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(res.Output), "sign 0 refused") || len(sig.calls()) != 0 {
		t.Fatalf("%s", res.Output)
	}
}

func TestRunRefusesProcessesOutsideTheChild(t *testing.T) {
	r, a, sig := newRunner(t, "hold")
	sock := make(chan string, 1)
	r.onListen = func(p string) { sock <- p }
	done := make(chan Result, 1)
	go func() {
		res, _ := r.Run(context.Background(), a, nil)
		done <- res
	}()
	var path string
	select {
	case path = <-sock:
	case res := <-done:
		t.Fatalf("run ended before listening: %+v", res)
	case <-time.After(30 * time.Second):
		t.Fatal("no socket after 30s")
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(sig.calls()) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	c, err := listener.Dial(path, time.Second)
	if err == nil {
		_, err = agent.NewClient(c).List()
		c.Close()
	}
	if err == nil {
		t.Fatal("a process outside the child's tree could use the run's socket")
	}
	res := <-done
	if res.Exit != 0 || len(sig.calls()) != 1 {
		t.Fatalf("%+v", res)
	}
}

func TestRunTimesOut(t *testing.T) {
	r, a, _ := newRunner(t, "sleep")
	a.Timeout = 300 * 1e6 // 300ms
	start := time.Now()
	res, err := r.Run(context.Background(), a, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Exit == 0 || !strings.Contains(res.Error, "timed out") || time.Since(start) > 10*time.Second {
		t.Fatalf("%+v after %v", res, time.Since(start))
	}
}

func TestRunKeepsTheOutputTail(t *testing.T) {
	r, a, _ := newRunner(t, "spam")
	r.MaxOutput = 4096
	res, err := r.Run(context.Background(), a, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Exit != 3 || !res.Truncated || len(res.Output) > 4096 || !bytes.HasSuffix(res.Output, []byte("THE END\n")) {
		t.Fatalf("exit %d truncated %v len %d", res.Exit, res.Truncated, len(res.Output))
	}
}

func TestRunNeedsAPhoneWithTheKey(t *testing.T) {
	r, a, _ := newRunner(t, "sign")
	_, a.Key = userKey(t)
	if _, err := r.Run(context.Background(), a, nil); err == nil || !strings.Contains(err.Error(), "phone") {
		t.Fatalf("err = %v", err)
	}
}

func TestRunLimitsConcurrency(t *testing.T) {
	r, a, _ := newRunner(t, "sleep")
	r.MaxConcurrent = 1
	a.Timeout = 2 * 1e9
	go func() { _, _ = r.Run(context.Background(), a, nil) }()
	deadline := time.Now().Add(2 * time.Second)
	for r.running.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if _, err := r.Run(context.Background(), a, nil); err == nil || !strings.Contains(err.Error(), "busy") {
		t.Fatalf("err = %v", err)
	}
}

func TestRunNamed(t *testing.T) {
	r, a, _ := newRunner(t, "sign")
	st := &Store{Path: t.TempDir() + "/actions.json"}
	if err := st.Add(a); err != nil {
		t.Fatal(err)
	}
	if res := r.RunNamed(context.Background(), st, "prod-pull", nil); res.Exit != 0 || res.Logins != 1 {
		t.Fatalf("%+v", res)
	}
	if res := r.RunNamed(context.Background(), st, "nope", nil); res.Exit != -1 || !strings.Contains(res.Error, `no action "nope"`) {
		t.Fatalf("%+v", res)
	}
}

// ssh writes its own messages to the run's log (-E); they follow the output,
// so a failed run still says why.
func TestRunAppendsTheSSHLog(t *testing.T) {
	r, a, _ := newRunner(t, "sshlog")
	res, err := r.Run(context.Background(), a, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Exit != 255 || string(res.Output) != "remote output\ndeploy@prod: Permission denied (publickey).\n" {
		t.Fatalf("%+v %q", res, res.Output)
	}
}

// grandchildPID reads the pid the "tree" and "orphan" children print.
func grandchildPID(t *testing.T, out []byte) int {
	t.Helper()
	var pid int
	if _, err := fmt.Sscanf(string(out), "grandchild %d", &pid); err != nil {
		t.Fatalf("no grandchild pid in %q", out)
	}
	return pid
}

func waitGone(t *testing.T, pid int) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if !processAlive(pid) {
			return
		}
	}
	t.Fatalf("process %d outlived the run", pid)
}

// A timeout ends everything the run started, not only its direct child (git
// runs ssh through more processes).
func TestRunTimeoutEndsTheWholeTree(t *testing.T) {
	r, a, _ := newRunner(t, "tree")
	a.Timeout = config.Duration(time.Second)
	res, err := r.Run(context.Background(), a, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Error, "timed out") {
		t.Fatalf("%+v %q", res, res.Output)
	}
	waitGone(t, grandchildPID(t, res.Output))
}

// Nothing the run started outlives it, even after the child itself exits.
func TestRunLeavesNoProcessBehind(t *testing.T) {
	r, a, _ := newRunner(t, "orphan")
	res, err := r.Run(context.Background(), a, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Exit != 0 {
		t.Fatalf("%+v %q", res, res.Output)
	}
	waitGone(t, grandchildPID(t, res.Output))
}

// SSHPipe runs ssh with the input, output, error output and exit status passed
// through (on Windows over overlapped pipes, which Win32-OpenSSH needs).
func TestSSHPipePassesEverythingThrough(t *testing.T) {
	t.Setenv("SILO_ACTIONS_CHILD", "cat")
	exe, _ := os.Executable()
	var out, errOut bytes.Buffer
	code := SSHPipe([]string{exe, "-test.run=^$"}, strings.NewReader("pack data"), &out, &errOut)
	if code != 7 || out.String() != "pack data" || errOut.String() != "remote stderr" {
		t.Fatalf("exit %d out %q err %q", code, out.String(), errOut.String())
	}
}
