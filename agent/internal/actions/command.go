package actions

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/leros1337/silo/agent/internal/procattr"
)

// hostKeyAlias is the name the pinned host key is stored under in the run's
// own known_hosts file, whatever name ssh is given.
const hostKeyAlias = "silo-action"

// runPaths are the per-run files: the one-shot agent socket (a named pipe on
// Windows), a known_hosts with only the pinned host key, the public key that
// ssh may offer and the log ssh writes its own messages to. SSHPipe, on
// Windows, is the silo-agent binary git runs its ssh through (SSHPipe).
type runPaths struct {
	Dir        string
	Socket     string
	KnownHosts string
	KeyFile    string
	Log        string
	SSHPipe    string
}

// shellQuote quotes s for a POSIX shell (the remote login shell, or the sh
// git runs GIT_SSH_COMMAND with). Plain words stay as they are.
func shellQuote(s string) string {
	if s != "" && strings.IndexFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("_@%+=:,./-", r))
	}) < 0 {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func shellJoin(argv []string) string {
	q := make([]string, len(argv))
	for i, s := range argv {
		q[i] = shellQuote(s)
	}
	return strings.Join(q, " ")
}

// RemoteCommand is the command line a via-ssh action asks the server to run.
func RemoteCommand(argv []string) string { return shellJoin(argv) }

// AuthorizedKeysLine is the authorized_keys entry that makes the server run
// only this action's command with its key, whatever the desktop asks for.
func AuthorizedKeysLine(a Action) (string, error) {
	if a.Via != ViaSSH {
		return "", errors.New("actions: only ssh actions run a fixed remote command")
	}
	pk, err := ssh.ParsePublicKey(a.Key)
	if err != nil {
		return "", err
	}
	cmd := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(RemoteCommand(a.Argv))
	key := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk)))
	return fmt.Sprintf(`restrict,command="%s" %s silo action %s`, cmd, key, a.Name), nil
}

// hostKeyAlgorithms pins the algorithm of the stored host key, so the server
// must present exactly that key.
func hostKeyAlgorithms(keyType string) string {
	if keyType == ssh.KeyAlgoRSA {
		return ssh.KeyAlgoRSASHA512 + "," + ssh.KeyAlgoRSASHA256
	}
	return keyType
}

// optValue prepares a path for an ssh -o value. On Windows it uses forward
// slashes, since Win32-OpenSSH reads `\\` as an escaped `\` (the pipe
// \\.\pipe\x would become \.\pipe\x); it quotes values with spaces, since ssh
// splits config values on whitespace.
func optValue(v string) string {
	v = filepath.ToSlash(v)
	if strings.ContainsAny(v, " \t") {
		return `"` + v + `"`
	}
	return v
}

// sshOptions read no ssh config (-F none): only the pinned host key, only
// the phone key through the run's socket, no other authentication method,
// and nothing that could keep or widen the approved connection.
func (a Action) sshOptions(p runPaths) []string {
	keyType := ""
	if pk, err := a.HostPublicKey(); err == nil {
		keyType = pk.Type()
	}
	o := [][2]string{
		{"BatchMode", "yes"},
		{"StrictHostKeyChecking", "yes"},
		{"UserKnownHostsFile", optValue(p.KnownHosts)},
		{"GlobalKnownHostsFile", "none"},
		{"HostKeyAlias", hostKeyAlias},
		{"HostKeyAlgorithms", hostKeyAlgorithms(keyType)},
		{"CheckHostIP", "no"},
		{"UpdateHostKeys", "no"},
		{"IdentityAgent", optValue(p.Socket)},
		{"IdentityFile", optValue(p.KeyFile)},
		{"IdentitiesOnly", "yes"},
		{"PreferredAuthentications", "publickey"},
		{"PasswordAuthentication", "no"},
		{"KbdInteractiveAuthentication", "no"},
		{"GSSAPIAuthentication", "no"},
		{"HostbasedAuthentication", "no"},
		{"ControlMaster", "no"},
		{"ControlPath", "none"},
		{"ForwardAgent", "no"},
		{"ForwardX11", "no"},
		{"ClearAllForwardings", "yes"},
		{"PermitLocalCommand", "no"},
		{"RequestTTY", "no"},
		{"ConnectTimeout", "20"},
		{"ServerAliveInterval", "15"},
		{"ServerAliveCountMax", "4"},
	}
	// -E: ssh's own messages go to the run's log, which the runner appends to
	// the output. Win32-OpenSSH never exits after logging to a stderr pipe.
	// (A plain argument, not a config value: no quoting or slashing.)
	args := []string{"-F", "none", "-E", p.Log}
	for _, kv := range o {
		args = append(args, "-o", kv[0]+"="+kv[1])
	}
	return append(args, "-p", strconv.Itoa(a.Port), "-l", a.User)
}

// childEnv is the daemon's environment without git and agent settings that
// could redirect the command, plus the run's own.
func childEnv(base []string, extra ...string) []string {
	env := make([]string, 0, len(base)+len(extra))
	for _, kv := range base {
		k, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(strings.ToUpper(k), "GIT_") || strings.EqualFold(k, "SSH_AUTH_SOCK") || strings.EqualFold(k, "SSH_ASKPASS") {
			continue
		}
		env = append(env, kv)
	}
	return append(env, extra...)
}

// command builds the child process: ssh for via-ssh, git in Dir for via-git
// (its ssh is GIT_SSH_COMMAND with the same options; GIT_ALLOW_PROTOCOL keeps
// it from reaching a remote any other way than SSH).
func (a Action) command(ctx context.Context, p runPaths, base []string) *exec.Cmd {
	var cmd *exec.Cmd
	switch a.Via {
	case ViaGit:
		gsc := append([]string{a.SSH}, a.sshOptions(p)...)
		gsc = append(gsc, "-o", "Hostname="+a.Hostname)
		if p.SSHPipe != "" {
			gsc = append([]string{p.SSHPipe, SSHPipeCommand}, gsc...)
		}
		cmd = exec.CommandContext(ctx, a.Git, a.Argv[1:]...)
		cmd.Args[0] = "git"
		cmd.Dir = a.Dir
		cmd.Env = childEnv(base, "SSH_AUTH_SOCK="+p.Socket, "GIT_SSH_COMMAND="+shellJoin(gsc),
			"GIT_SSH_VARIANT=ssh", "GIT_ALLOW_PROTOCOL=ssh", "GIT_TERMINAL_PROMPT=0")
	default:
		// -n: the remote command reads no input (Win32-OpenSSH otherwise waits
		// on stdin and never exits). Git keeps stdin: it carries the pack protocol.
		args := append(a.sshOptions(p), "-n", a.Hostname, RemoteCommand(a.Argv))
		cmd = exec.CommandContext(ctx, a.SSH, args...)
		cmd.Env = childEnv(base, "SSH_AUTH_SOCK="+p.Socket)
	}
	return procattr.HideConsole(cmd)
}
