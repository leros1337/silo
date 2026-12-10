package actions

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/leros1337/silo/agent/internal/config"
)

// Spec is what `silo-agent action add` was given.
type Spec struct {
	Name string
	// SSH is the ssh destination (via ssh), GitDir the repository (via git).
	SSH    string
	GitDir string
	Remote string // git remote (default "origin")
	Argv   []string
	Key    []byte
	// HostKey overrides the known_hosts lookup (authorized_keys format).
	HostKey   string
	Timeout   time.Duration
	MaxLogins int
}

// Resolver turns a Spec into an Action using the user's ssh and git setup.
// It runs in the CLI, with the user's PATH and ssh config.
type Resolver struct {
	Exec     func(name string, args ...string) ([]byte, error)
	LookPath func(string) (string, error)
}

func (r Resolver) exec(name string, args ...string) ([]byte, error) {
	if r.Exec != nil {
		return r.Exec(name, args...)
	}
	out, err := exec.Command(name, args...).Output()
	var ee *exec.ExitError
	if errors.As(err, &ee) && len(ee.Stderr) > 0 {
		err = fmt.Errorf("%w: %s", err, strings.TrimSpace(string(ee.Stderr)))
	}
	return out, err
}

func (r Resolver) lookPath(s string) (string, error) {
	if r.LookPath != nil {
		return r.LookPath(s)
	}
	if s == "ssh" {
		return FindSSH()
	}
	return absLookPath(s)
}

// FindSSH returns the OpenSSH client actions run. On Windows that is Windows
// OpenSSH when installed, even if another ssh (Git for Windows' MSYS build,
// which can't reach the agent's named pipe) comes first on PATH; elsewhere,
// and as a fallback, the ssh on PATH.
func FindSSH() (string, error) {
	if p := systemSSH(); p != "" {
		return p, nil
	}
	return absLookPath("ssh")
}

func absLookPath(s string) (string, error) {
	p, err := exec.LookPath(s)
	if err != nil {
		return "", err
	}
	return filepath.Abs(p)
}

// Build resolves s: the effective ssh settings (`ssh -G`), the pinned host
// key (known_hosts) and absolute tool paths.
func (r Resolver) Build(s Spec) (Action, error) {
	if (s.SSH == "") == (s.GitDir == "") {
		return Action{}, errors.New("actions: give either an ssh destination or a git repository")
	}
	sshPath, err := r.lookPath("ssh")
	if err != nil {
		return Action{}, fmt.Errorf("actions: ssh not found: %w", err)
	}
	a := Action{Name: s.Name, Argv: slices.Clone(s.Argv), Key: slices.Clone(s.Key), SSH: sshPath,
		Timeout: config.Duration(s.Timeout), MaxLogins: s.MaxLogins, Added: time.Now().UTC().Truncate(time.Second)}

	var dest, user string
	var port int
	if s.SSH != "" {
		if strings.HasPrefix(s.SSH, "-") {
			return Action{}, fmt.Errorf("actions: bad ssh destination %q", s.SSH)
		}
		a.Via, a.Host, dest = ViaSSH, s.SSH, s.SSH
	} else {
		dir, err := filepath.Abs(s.GitDir)
		if err != nil {
			return Action{}, err
		}
		gitPath, err := r.lookPath("git")
		if err != nil {
			return Action{}, fmt.Errorf("actions: git not found: %w", err)
		}
		remote := s.Remote
		if remote == "" {
			remote = "origin"
		}
		out, err := r.exec(gitPath, "-C", dir, "remote", "get-url", remote)
		if err != nil {
			return Action{}, fmt.Errorf("actions: git remote %q in %s: %w", remote, dir, err)
		}
		gr, err := parseGitRemote(strings.TrimSpace(string(out)))
		if err != nil {
			return Action{}, err
		}
		a.Via, a.Dir, a.Git, a.Host, dest, user, port = ViaGit, dir, gitPath, gr.Host, gr.Host, gr.User, gr.Port
	}

	args := []string{"-G", dest}
	if port != 0 {
		args = []string{"-G", "-p", strconv.Itoa(port), dest}
	}
	out, err := r.exec(sshPath, args...)
	if err != nil {
		return Action{}, fmt.Errorf("actions: ssh -G %s: %w", dest, err)
	}
	c, err := parseSSHG(out)
	if err != nil {
		return Action{}, fmt.Errorf("actions: %s: %w", dest, err)
	}
	a.Hostname, a.Port, a.User = c.Hostname, c.Port, c.User
	if user != "" {
		a.User = user
	}

	if s.HostKey != "" {
		pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(s.HostKey))
		if err != nil {
			return Action{}, fmt.Errorf("actions: host key: %w", err)
		}
		a.HostKey = authorizedKey(pk)
	} else {
		name := c.HostKeyAlias
		if name == "" {
			name = c.Hostname
		}
		pk, err := findHostKey(c.KnownHosts, name, c.Port)
		if err != nil {
			return Action{}, fmt.Errorf("actions: %w (connect once with `ssh %s` to trust it, or pass --host-key)", err, dest)
		}
		a.HostKey = authorizedKey(pk)
	}
	return a, a.Validate()
}

func authorizedKey(pk ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk)))
}

type gitRemote struct {
	User, Host string
	Port       int
}

// parseGitRemote accepts SSH remotes: ssh://[user@]host[:port]/path (also
// git+ssh / ssh+git) and scp-like [user@]host:path.
func parseGitRemote(s string) (gitRemote, error) {
	notSSH := fmt.Errorf("actions: remote %q is not an SSH remote (git actions need an SSH login to approve)", s)
	if scheme, _, ok := strings.Cut(s, "://"); ok {
		switch scheme {
		case "ssh", "git+ssh", "ssh+git":
		default:
			return gitRemote{}, notSSH
		}
		u, err := url.Parse("ssh" + s[len(scheme):])
		if err != nil || u.Hostname() == "" {
			return gitRemote{}, notSSH
		}
		g := gitRemote{User: u.User.Username(), Host: u.Hostname()}
		if p := u.Port(); p != "" {
			if g.Port, err = strconv.Atoi(p); err != nil {
				return gitRemote{}, notSSH
			}
		}
		return g, checkHost(g, s)
	}
	// scp-like: a colon before the first slash, and not a Windows drive.
	colon := strings.IndexByte(s, ':')
	if colon <= 1 || (strings.IndexByte(s, '/') >= 0 && strings.IndexByte(s, '/') < colon) {
		return gitRemote{}, notSSH
	}
	host := s[:colon]
	g := gitRemote{Host: host}
	if at := strings.LastIndexByte(host, '@'); at >= 0 {
		g.User, g.Host = host[:at], host[at+1:]
	}
	return g, checkHost(g, s)
}

func checkHost(g gitRemote, s string) error {
	if g.Host == "" || strings.HasPrefix(g.Host, "-") || strings.HasPrefix(g.User, "-") {
		return fmt.Errorf("actions: remote %q has no usable host", s)
	}
	return nil
}

type sshG struct {
	Hostname, User, HostKeyAlias string
	Port                         int
	KnownHosts                   []string
}

// parseSSHG reads `ssh -G` output. Proxies are refused: the runner reads no
// ssh config, and a jump host would need its own approved login.
func parseSSHG(out []byte) (sshG, error) {
	var c sshG
	var user, global []string
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		k, v, _ := strings.Cut(strings.TrimSpace(sc.Text()), " ")
		v = strings.TrimSpace(v)
		switch strings.ToLower(k) {
		case "hostname":
			c.Hostname = v
		case "user":
			c.User = v
		case "port":
			c.Port, _ = strconv.Atoi(v)
		case "hostkeyalias":
			if v != "none" {
				c.HostKeyAlias = v
			}
		case "userknownhostsfile":
			user = strings.Fields(v)
		case "globalknownhostsfile":
			global = strings.Fields(v)
		case "proxyjump", "proxycommand":
			if v != "" && v != "none" {
				return sshG{}, fmt.Errorf("uses a %s, which actions don't support", strings.ToLower(k))
			}
		}
	}
	if c.Hostname == "" || c.Port == 0 || c.User == "" {
		return sshG{}, errors.New("ssh -G gave no hostname, port or user")
	}
	home, _ := os.UserHomeDir()
	for _, f := range append(user, global...) {
		if f == "none" {
			continue
		}
		if rest, ok := strings.CutPrefix(f, "~/"); ok && home != "" {
			f = filepath.Join(home, rest)
		}
		c.KnownHosts = append(c.KnownHosts, f)
	}
	return c, nil
}

var hostKeyPreference = []string{ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521, ssh.KeyAlgoRSA}

// findHostKey returns the best known host key for host:port from the given
// known_hosts files (hashed entries included; missing files skipped).
func findHostKey(files []string, host string, port int) (ssh.PublicKey, error) {
	var existing []string
	for _, f := range files {
		if st, err := os.Stat(f); err == nil && st.Mode().IsRegular() {
			existing = append(existing, f)
		}
	}
	notFound := fmt.Errorf("no host key for %s in known_hosts", knownhosts.Normalize(net.JoinHostPort(host, strconv.Itoa(port))))
	if len(existing) == 0 {
		return nil, notFound
	}
	cb, err := knownhosts.New(existing...)
	if err != nil {
		return nil, fmt.Errorf("known_hosts: %w", err)
	}
	// Ask with a key nobody knows: the error lists the keys that are known.
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	probe, _ := ssh.NewPublicKey(pub)
	err = cb(net.JoinHostPort(host, strconv.Itoa(port)), &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: port}, probe)
	var ke *knownhosts.KeyError
	if !errors.As(err, &ke) || len(ke.Want) == 0 {
		return nil, notFound
	}
	for _, typ := range hostKeyPreference {
		for _, k := range ke.Want {
			if k.Key.Type() == typ {
				return k.Key, nil
			}
		}
	}
	return nil, fmt.Errorf("%s has only host keys of types actions don't support", host)
}
