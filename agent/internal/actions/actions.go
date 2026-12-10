// Package actions runs named commands that need an SSH login, so the phone
// shows the exact command next to the login it approves (PROTOCOL.md §4.1.1).
//
// Actions are defined in advance by the desktop owner (actions.json, 0600) and
// started by name (`silo-agent action run`). The daemon, not the caller,
// spawns the command and serves it a one-shot agent socket that adds the
// action to its sign requests.
package actions

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/leros1337/silo/agent/internal/config"
	"github.com/leros1337/silo/agent/internal/fsutil"
	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/proto"
	"github.com/leros1337/silo/proto/go/sshwire"
)

// Transports (msg.ActionVia*).
const (
	ViaSSH = msg.ActionViaSSH
	ViaGit = msg.ActionViaGit
)

const (
	// DefaultTimeout bounds a run, approval included.
	DefaultTimeout = 10 * time.Minute
	// MaxLogins caps the per-action login limit.
	MaxLogins = 16
	// defaultSSHLogins: one connection. defaultGitLogins: room for a pull
	// that also fetches submodules.
	defaultSSHLogins = 1
	defaultGitLogins = 3
)

// GitSubcommands are the git commands a via-git action may run: each one
// reaches the remote, so it can't do anything without the approved login.
var GitSubcommands = []string{"pull", "fetch", "push"}

// Action is one entry of actions.json.
type Action struct {
	Name string `json:"name"`
	Via  string `json:"via"`
	// Host is what the user named: the ssh destination ("prod") or the git
	// remote's host. Shown on the phone.
	Host string `json:"host"`
	// Hostname and Port are where ssh connects (resolved with `ssh -G` when
	// the action was added; the runner reads no ssh config).
	Hostname string `json:"hostname"`
	Port     int    `json:"port"`
	User     string `json:"user"`
	// HostKey is the pinned server host key, authorized_keys format.
	HostKey string `json:"host_key"`
	// Argv is the remote command (ssh) or the local git command (git).
	Argv []string `json:"argv"`
	// Dir is the repository (git only).
	Dir string `json:"dir,omitempty"`
	// Key is the SSH public key blob (held by a paired phone) that logs in.
	Key proto.B64 `json:"key"`
	// SSH and Git are absolute paths, resolved when the action was added:
	// the agent started at login has a minimal PATH.
	SSH string `json:"ssh"`
	Git string `json:"git,omitempty"`
	// Timeout bounds a run (default DefaultTimeout).
	Timeout config.Duration `json:"timeout,omitempty"`
	// MaxLogins caps signatures per run (default 1 for ssh, 3 for git).
	MaxLogins int       `json:"max_logins,omitempty"`
	Added     time.Time `json:"added"`
}

// Logins is the per-run signature limit.
func (a Action) Logins() int {
	switch {
	case a.MaxLogins > 0:
		return a.MaxLogins
	case a.Via == ViaGit:
		return defaultGitLogins
	default:
		return defaultSSHLogins
	}
}

// RunTimeout is the run time limit.
func (a Action) RunTimeout() time.Duration {
	if a.Timeout > 0 {
		return a.Timeout.D()
	}
	return DefaultTimeout
}

// HostPublicKey parses HostKey.
func (a Action) HostPublicKey() (ssh.PublicKey, error) {
	pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(a.HostKey))
	if err != nil {
		return nil, fmt.Errorf("actions: host key: %w", err)
	}
	return pk, nil
}

// Msg is the §4.1.1 ctx.action for this action. HostKey must be valid.
func (a Action) Msg(caller *msg.Process) *msg.Action {
	fp := ""
	if pk, err := a.HostPublicKey(); err == nil {
		fp = ssh.FingerprintSHA256(pk)
	}
	return &msg.Action{Name: a.Name, Via: a.Via, Host: a.Host, User: a.User, HostKey: fp,
		Argv: slices.Clone(a.Argv), Dir: a.Dir, Caller: caller}
}

// Validate checks an action before it is stored or run.
func (a Action) Validate() error {
	if _, err := a.HostPublicKey(); err != nil {
		return err
	}
	if err := a.Msg(nil).Validate(); err != nil {
		return err
	}
	for what, s := range map[string]string{"host": a.Host, "hostname": a.Hostname, "user": a.User} {
		if s == "" || strings.HasPrefix(s, "-") || strings.ContainsAny(s, " \t\r\n'\"\\") {
			return fmt.Errorf("actions: %s %q is not usable", what, s)
		}
	}
	if a.Port < 1 || a.Port > 65535 {
		return fmt.Errorf("actions: port %d out of range", a.Port)
	}
	if _, err := sshwire.ValidateKeyBlob(a.Key); err != nil {
		return fmt.Errorf("actions: key: %w", err)
	}
	if !filepath.IsAbs(a.SSH) {
		return errors.New("actions: ssh must be an absolute path")
	}
	if a.Timeout < 0 || a.MaxLogins < 0 || a.MaxLogins > MaxLogins {
		return errors.New("actions: timeout or max_logins out of range")
	}
	if a.Via == ViaGit {
		if !filepath.IsAbs(a.Git) {
			return errors.New("actions: git must be an absolute path")
		}
		if len(a.Argv) < 2 || a.Argv[0] != "git" || !slices.Contains(GitSubcommands, a.Argv[1]) {
			return fmt.Errorf("actions: a git action runs git %s (the repository is --dir)",
				strings.Join(GitSubcommands, "|"))
		}
	}
	return nil
}

type file struct {
	Actions []Action `json:"actions"`
}

// Store is actions.json. The daemon reads it on every run, so changes made
// by `silo-agent action` apply at once.
type Store struct {
	Path string
	mu   sync.Mutex
}

func (s *Store) read() ([]Action, error) {
	raw, err := fsutil.ReadFile(s.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var f file
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("actions: %s: %w", s.Path, err)
	}
	for _, a := range f.Actions {
		if err := a.Validate(); err != nil {
			return nil, fmt.Errorf("actions: %s: action %q: %w", s.Path, a.Name, err)
		}
	}
	return f.Actions, nil
}

func (s *Store) write(list []Action) error {
	if list == nil {
		list = []Action{}
	}
	raw, err := json.MarshalIndent(file{Actions: list}, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(s.Path, append(raw, '\n'), 0o600)
}

// List returns every action.
func (s *Store) List() ([]Action, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.read()
}

// Get returns the action called name.
func (s *Store) Get(name string) (Action, bool, error) {
	list, err := s.List()
	if err != nil {
		return Action{}, false, err
	}
	for _, a := range list {
		if a.Name == name {
			return a, true, nil
		}
	}
	return Action{}, false, nil
}

// Add stores a new action; the name must be unused.
func (s *Store) Add(a Action) error {
	if err := a.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := fsutil.Lock(s.Path)
	if err != nil {
		return err
	}
	defer unlock()
	list, err := s.read()
	if err != nil {
		return err
	}
	if slices.ContainsFunc(list, func(b Action) bool { return b.Name == a.Name }) {
		return fmt.Errorf("actions: %q already exists (remove it first)", a.Name)
	}
	return s.write(append(list, a))
}

// Remove deletes the action called name; false if there was none.
func (s *Store) Remove(name string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := fsutil.Lock(s.Path)
	if err != nil {
		return false, err
	}
	defer unlock()
	list, err := s.read()
	if err != nil {
		return false, err
	}
	n := len(list)
	list = slices.DeleteFunc(list, func(b Action) bool { return b.Name == name })
	if len(list) == n {
		return false, nil
	}
	return true, s.write(list)
}
