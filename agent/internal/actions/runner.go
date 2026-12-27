package actions

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/leros1337/silo/agent/internal/listener"
	"github.com/leros1337/silo/agent/internal/peer"
	"github.com/leros1337/silo/agent/internal/sshagent"
	"github.com/leros1337/silo/agent/internal/store"
	"github.com/leros1337/silo/proto/go/msg"
)

const (
	// DefaultMaxOutput is how much output (the tail) a run keeps.
	DefaultMaxOutput = 256 << 10
	// DefaultMaxConcurrent caps simultaneous runs.
	DefaultMaxConcurrent = 4
)

var (
	ErrBusy        = errors.New("actions: busy, too many actions running")
	ErrNoPhone     = errors.New("actions: no paired phone holds this action's key")
	errWrongKey    = errors.New("actions: this socket only signs with the action's key")
	errLoginsSpent = errors.New("actions: this run used all its logins")
)

// Result is what a run produced.
type Result struct {
	// Exit is the child's exit status, -1 if it was killed or never ran.
	Exit int `json:"exit"`
	// Output is the tail of stdout and stderr, interleaved.
	Output    []byte `json:"output"`
	Truncated bool   `json:"truncated,omitempty"`
	// Logins counts the sign requests the child made (refused ones too).
	Logins int    `json:"logins"`
	Error  string `json:"error,omitempty"`
}

// Runner runs actions. Its Keys and Signer are the daemon's store and broker.
type Runner struct {
	Keys    sshagent.Keys
	Signer  sshagent.Signer
	Desktop string
	Log     *slog.Logger
	// TempDir holds the per-run directories (default os.TempDir()).
	TempDir       string
	MaxOutput     int
	MaxConcurrent int
	// Command builds the child (default Action.command); tests replace it.
	Command func(ctx context.Context, a Action, p runPaths, env []string) *exec.Cmd
	// SSHPipe is the silo-agent binary that git runs its ssh through on
	// Windows (silo-agent ssh-pipe); git actions there need it.
	SSHPipe string

	running  atomic.Int32
	onListen func(socket string) // tests
	onStart  func()              // tests: the command runs, its pid is not recorded yet
}

func (r *Runner) log() *slog.Logger {
	if r.Log != nil {
		return r.Log
	}
	return slog.New(slog.DiscardHandler)
}

// Run runs a, started by caller. An error means it could not start; a
// command that failed is a Result with a non-zero Exit.
func (r *Runner) Run(ctx context.Context, a Action, caller *msg.Process) (Result, error) {
	if err := a.Validate(); err != nil {
		return Result{}, err
	}
	limit := r.MaxConcurrent
	if limit <= 0 {
		limit = DefaultMaxConcurrent
	}
	if r.running.Add(1) > int32(limit) {
		r.running.Add(-1)
		return Result{}, ErrBusy
	}
	defer r.running.Add(-1)

	keys := oneKey{inner: r.Keys, blob: a.Key}
	if len(keys.Phones()) == 0 {
		return Result{}, ErrNoPhone
	}

	p, cleanup, err := r.prepare(a)
	if err != nil {
		return Result{}, err
	}
	defer cleanup()
	l, err := listener.Listen(p.Socket)
	if err != nil {
		return Result{}, fmt.Errorf("actions: agent socket: %w", err)
	}
	if r.onListen != nil {
		r.onListen(p.Socket)
	}

	ctx, cancel := context.WithTimeout(ctx, a.RunTimeout())
	defer cancel()
	signer := &actionSigner{inner: r.Signer, action: a, msg: a.Msg(caller), max: a.Logins()}
	var childPID int
	pidKnown := make(chan struct{}) // closed once childPID is set
	srv := &sshagent.Server{Keys: keys, Signer: signer, Desktop: r.Desktop, Log: r.log()}
	cl := &childListener{Listener: l, log: r.log(), allow: func(c net.Conn) bool {
		// The command can connect before Start has returned here.
		select {
		case <-pidKnown:
		case <-ctx.Done():
			return false
		}
		pid, err := peer.ConnPID(c)
		return err == nil && peer.DescendsFrom(pid, childPID)
	}}
	served := make(chan struct{})
	go func() { _ = srv.Serve(ctx, cl); close(served) }()
	defer func() { cancel(); <-served }()

	build := r.Command
	if build == nil {
		build = func(ctx context.Context, a Action, p runPaths, env []string) *exec.Cmd { return a.command(ctx, p, env) }
	}
	cmd := build(ctx, a, p, os.Environ())
	group := newProcGroup(cmd)
	defer group.close()
	cmd.WaitDelay = 2 * time.Second
	out := &tailBuffer{max: r.MaxOutput}
	if out.max <= 0 {
		out.max = DefaultMaxOutput
	}
	output, err := attachOutput(cmd, out)
	if err != nil {
		return Result{}, err
	}
	cmd.Stdin = nil

	start := time.Now()
	log := r.log().With("action", a.Name, "via", a.Via, "host", a.Host)
	if caller != nil {
		log = log.With("caller", caller.Name, "caller_pid", caller.PID)
	}
	log.Info("action starting", "argv", a.Argv)
	if err := cmd.Start(); err != nil {
		output.finish()
		return Result{Exit: -1, Error: err.Error()}, nil
	}
	if r.onStart != nil {
		r.onStart()
	}
	group.started(cmd.Process)
	childPID = cmd.Process.Pid
	close(pidKnown)
	output.started()
	waitErr := cmd.Wait()
	output.finish()

	res := Result{Exit: cmd.ProcessState.ExitCode(), Logins: int(signer.used.Load())}
	appendSSHLog(out, p.Log)
	res.Output, res.Truncated = out.bytes()
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		res.Exit, res.Error = -1, fmt.Sprintf("timed out after %s", a.RunTimeout())
	case ctx.Err() != nil:
		res.Exit, res.Error = -1, "cancelled"
	case waitErr != nil && res.Exit == -1:
		res.Error = waitErr.Error()
	}
	log.Info("action finished", "exit", res.Exit, "logins", res.Logins, "error", res.Error,
		"duration", time.Since(start).Round(time.Millisecond))
	if res.Logins == 0 && res.Exit == 0 {
		log.Warn("action ran without an SSH login, so it was never shown on the phone")
	}
	return res, nil
}

// prepare creates the run directory (0700) with the pinned known_hosts and
// the key's public half, and picks the socket path.
func (r *Runner) prepare(a Action) (runPaths, func(), error) {
	dir, err := os.MkdirTemp(r.TempDir, "silo-run-")
	if err != nil {
		return runPaths{}, nil, err
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	if err := os.Chmod(dir, 0o700); err != nil {
		cleanup()
		return runPaths{}, nil, err
	}
	p := runPaths{Dir: dir, Socket: filepath.Join(dir, "agent.sock"),
		KnownHosts: filepath.Join(dir, "known_hosts"), KeyFile: filepath.Join(dir, "key.pub"),
		Log: filepath.Join(dir, "ssh.log")}
	if runtime.GOOS == "windows" {
		var b [12]byte
		_, _ = rand.Read(b[:])
		p.Socket = `\\.\pipe\silo-run-` + hex.EncodeToString(b[:])
		if a.Via == ViaGit {
			if r.SSHPipe == "" {
				cleanup()
				return runPaths{}, nil, errors.New("actions: git actions on Windows need silo-agent ssh-pipe (Runner.SSHPipe)")
			}
			p.SSHPipe = r.SSHPipe
		}
	}
	pk, err := ssh.ParsePublicKey(a.Key)
	if err != nil {
		cleanup()
		return runPaths{}, nil, err
	}
	if err := os.WriteFile(p.KnownHosts, []byte(hostKeyAlias+" "+strings.TrimSpace(a.HostKey)+"\n"), 0o600); err != nil {
		cleanup()
		return runPaths{}, nil, err
	}
	if err := os.WriteFile(p.KeyFile, ssh.MarshalAuthorizedKey(pk), 0o600); err != nil {
		cleanup()
		return runPaths{}, nil, err
	}
	return p, cleanup, nil
}

// actionSigner adds the action to each sign request, signs only with the
// action's key and at most max times.
type actionSigner struct {
	inner  sshagent.Signer
	action Action
	msg    *msg.Action
	max    int
	used   atomic.Int32
}

func (s *actionSigner) Sign(ctx context.Context, keyBlob, data []byte, flags uint32, sc *msg.SignContext) ([]byte, error) {
	if !bytes.Equal(keyBlob, s.action.Key) {
		return nil, errWrongKey
	}
	if int(s.used.Add(1)) > s.max {
		return nil, errLoginsSpent
	}
	c := msg.SignContext{}
	if sc != nil {
		c = *sc
	}
	c.Action = s.msg
	return s.inner.Sign(ctx, keyBlob, data, flags, &c)
}

// oneKey lists only the action's key.
type oneKey struct {
	inner sshagent.Keys
	blob  []byte
}

func (k oneKey) Phones() []store.Phone {
	var out []store.Phone
	for _, p := range k.inner.Phones() {
		for _, key := range p.Keys {
			if bytes.Equal(key.Blob, k.blob) {
				p.Keys = []store.Key{key}
				out = append(out, p)
				break
			}
		}
	}
	return out
}

// childListener drops connections from processes outside the child's tree.
type childListener struct {
	net.Listener
	allow func(net.Conn) bool
	log   *slog.Logger
}

func (l *childListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if l.allow(c) {
			return c, nil
		}
		l.log.Warn("refused a connection to an action's agent socket from outside the action")
		_ = c.Close()
	}
}

// maxSSHLog caps how much of ssh's own log is appended to the output.
const maxSSHLog = 16 << 10

// appendSSHLog adds the end of ssh's log (-E) after the command's output, on
// a line of its own, so a failed run still says why ssh gave up.
func appendSSHLog(out *tailBuffer, path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	if st, err := f.Stat(); err == nil && st.Size() > maxSSHLog {
		_, _ = f.Seek(-maxSSHLog, io.SeekEnd)
	}
	b, _ := io.ReadAll(io.LimitReader(f, maxSSHLog))
	if b = bytes.TrimRight(b, "\r\n"); len(b) == 0 {
		return
	}
	if cur, _ := out.bytes(); len(cur) > 0 && cur[len(cur)-1] != '\n' {
		_, _ = out.Write([]byte("\n"))
	}
	_, _ = out.Write(append(b, '\n'))
}

// tailBuffer keeps the last max bytes written to it.
type tailBuffer struct {
	max       int
	mu        sync.Mutex
	buf       []byte
	truncated bool
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf = append(t.buf, p...)
	if over := len(t.buf) - t.max; over > 0 {
		t.buf = append(t.buf[:0], t.buf[over:]...)
		t.truncated = true
	}
	return len(p), nil
}

func (t *tailBuffer) bytes() ([]byte, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return bytes.Clone(t.buf), t.truncated
}

// RunNamed looks name up in st and runs it. Every failure is in the Result
// (Exit -1 and Error when the action could not start).
func (r *Runner) RunNamed(ctx context.Context, st *Store, name string, caller *msg.Process) Result {
	a, ok, err := st.Get(name)
	switch {
	case err != nil:
		return Result{Exit: -1, Error: err.Error()}
	case !ok:
		return Result{Exit: -1, Error: fmt.Sprintf("no action %q (see silo-agent action list)", name)}
	}
	res, err := r.Run(ctx, a, caller)
	if err != nil {
		return Result{Exit: -1, Error: err.Error()}
	}
	return res
}
