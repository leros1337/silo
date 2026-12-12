package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/leros1337/silo/agent/internal/config"
	"github.com/leros1337/silo/agent/internal/listener"
	"github.com/leros1337/silo/agent/internal/sshsig"
)

// silo-agent as git's gpg.ssh.program: git runs it like ssh-keygen
// (`-Y sign -n git -f <key> [-U] <file>`, and -Y verify / find-principals /
// check-novalidate to check signatures). Signing goes to the phone when the
// key is a phone key, or when the user is away; otherwise to the configured
// signer (1Password's op-ssh-sign, ssh-keygen). Everything else goes to
// ssh-keygen.

// Replaced in tests.
var (
	dialAgent  = func(addr string) (io.ReadWriteCloser, error) { return listener.Dial(addr, time.Second) }
	runProgram = func(prog string, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
		cmd := exec.Command(prog, args...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, stdout, stderr
		err := cmd.Run()
		var ee *exec.ExitError
		switch {
		case err == nil:
			return 0
		case errors.As(err, &ee):
			return ee.ExitCode()
		default:
			fmt.Fprintf(stderr, "silo-agent: %s: %v\n", prog, err)
			return 255
		}
	}
	fileExists = func(p string) bool {
		st, err := os.Stat(p)
		if err != nil {
			st, err = os.Lstat(p) // Microsoft Store app aliases (WindowsApps\op-ssh-sign.exe) don't Stat
		}
		return err == nil && !st.IsDir()
	}
)

// signRequest is a parsed `-Y sign` call.
type signRequest struct {
	namespace string
	keyFile   string
	files     []string
}

// parseSign accepts the `-Y sign` options git and people use. ok is false for
// anything else, which then goes to the fallback signer unchanged.
func parseSign(args []string) (r signRequest, ok bool) {
	if len(args) < 2 || args[0] != "-Y" || args[1] != "sign" {
		return r, false
	}
	i := 2
	for ; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-U" || a == "-q":
		case a == "-n" || a == "-f":
			if i+1 >= len(args) {
				return r, false
			}
			if a == "-n" {
				r.namespace = args[i+1]
			} else {
				r.keyFile = args[i+1]
			}
			i++
		case strings.HasPrefix(a, "-") && a != "-":
			return r, false // -O, -I, … : not ours to interpret
		default:
			r.files = append(r.files, args[i:]...)
			i = len(args)
		}
	}
	if r.namespace == "" || r.keyFile == "" || len(r.files) == 0 {
		return r, false
	}
	return r, true
}

// runKeygen is main for `silo-agent -Y …`.
func runKeygen(dir string, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) < 2 || args[1] != "sign" {
		return runProgram(sshKeygen(), args, stdin, stdout, stderr)
	}
	cfg, err := config.Load(dir)
	if err != nil {
		fmt.Fprintln(stderr, "silo-agent:", err)
		return 255
	}
	fallback := func() int {
		prog, err := signFallback(cfg)
		if err != nil {
			fmt.Fprintln(stderr, "silo-agent:", err)
			return 255
		}
		return runProgram(prog, args, stdin, stdout, stderr)
	}
	req, ok := parseSign(args)
	if !ok {
		return fallback()
	}
	conn, err := dialAgent(cfg.AgentAddress())
	if err != nil {
		return fallback() // silo-agent is not running
	}
	defer conn.Close()
	ag := agent.NewClient(conn)
	keys, err := ag.List()
	if err != nil {
		return fallback()
	}
	key := phoneKeyIn(keys, req.keyFile)
	why := "the signing key is a phone key"
	if key == nil {
		st := awayCheck(cfg.AgentAddress(), cfg.AwayThreshold())
		if !st.Away {
			return fallback()
		}
		if key, err = pickSignKey(keys, cfg.SignKey); err != nil {
			fmt.Fprintln(stderr, "silo-agent:", err)
			return fallback()
		}
		why = st.String()
	}
	fmt.Fprintf(stderr, "silo-agent: approve the signature on your phone (%s; %s)\n", why, key.Comment)
	pub, err := ssh.ParsePublicKey(key.Blob)
	if err != nil {
		fmt.Fprintln(stderr, "silo-agent:", err)
		return 255
	}
	for _, f := range req.files {
		if err := signFile(ag, pub, req.namespace, f, stdin, stdout); err != nil {
			if strings.Contains(err.Error(), "failed to sign") {
				err = fmt.Errorf("the phone did not sign (denied, or no answer within %s)", cfg.RequestTimeout.D())
			}
			fmt.Fprintf(stderr, "silo-agent: sign %s: %v\n", f, err)
			return 255
		}
	}
	return 0
}

// signFile writes <file>.sig like ssh-keygen; "-" signs stdin to stdout.
func signFile(ag agent.ExtendedAgent, pub ssh.PublicKey, namespace, file string, stdin io.Reader, stdout io.Writer) error {
	if file == "-" {
		sig, err := sshsig.Sign(ag, pub, namespace, stdin)
		if err != nil {
			return err
		}
		_, err = stdout.Write(sig)
		return err
	}
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	sig, err := sshsig.Sign(ag, pub, namespace, f)
	_ = f.Close()
	if err != nil {
		return err
	}
	return os.WriteFile(file+".sig", sig, 0o644)
}

// phoneKeyIn returns the agent key whose public half is in keyFile (git
// writes user.signingkey there), or nil.
func phoneKeyIn(keys []*agent.Key, keyFile string) *agent.Key {
	raw, err := os.ReadFile(keyFile)
	if err != nil {
		return nil
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(raw)
	if err != nil {
		return nil
	}
	want := string(pub.Marshal())
	for _, k := range keys {
		if string(k.Blob) == want {
			return k
		}
	}
	return nil
}

// pickSignKey chooses the phone key for signatures made while away: the one
// sign_key names (key name or SHA256 fingerprint), else a Secure Enclave
// P-256 key, then a software key, then any other key ssh-keygen can verify.
func pickSignKey(keys []*agent.Key, want string) (*agent.Key, error) {
	if want != "" {
		for _, k := range keys {
			pub, err := ssh.ParsePublicKey(k.Blob)
			if err != nil {
				continue
			}
			if ssh.FingerprintSHA256(pub) == want || strings.HasPrefix(k.Comment, want+" (silo:") {
				return k, nil
			}
		}
		return nil, fmt.Errorf("sign_key %q: no such key in the agent", want)
	}
	var best *agent.Key
	bestRank := 99
	for _, k := range keys {
		rank := 99
		switch k.Format {
		case ssh.KeyAlgoECDSA256:
			rank = 0
			if strings.Contains(k.Comment, "software key") {
				rank = 1
			}
		case ssh.KeyAlgoED25519, ssh.KeyAlgoRSA, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521:
			rank = 2
		}
		if rank < bestRank {
			best, bestRank = k, rank
		}
	}
	if best == nil {
		return nil, errors.New("the agent offers no key ssh-keygen can verify; pair a phone with a P-256 key")
	}
	return best, nil
}

// signFallback is the signer for when the user is at the computer.
func signFallback(cfg config.Config) (string, error) {
	prog := cfg.SignFallback
	if prog == "" {
		prog = defaultSignFallback(runtime.GOOS)
	}
	if self, err := os.Executable(); err == nil && samePath(self, prog) {
		return "", errors.New("sign_fallback points at silo-agent itself; set it to op-ssh-sign or ssh-keygen")
	}
	return prog, nil
}

func samePath(a, b string) bool {
	ra, err1 := filepath.EvalSymlinks(a)
	rb, err2 := filepath.EvalSymlinks(b)
	return err1 == nil && err2 == nil && ra == rb
}

// defaultSignFallback finds 1Password's op-ssh-sign, else ssh-keygen.
func defaultSignFallback(goos string) string {
	var candidates []string
	switch goos {
	case "darwin":
		candidates = []string{"/Applications/1Password.app/Contents/MacOS/op-ssh-sign"}
		if home, err := os.UserHomeDir(); err == nil {
			candidates = append(candidates, filepath.Join(home, "Applications/1Password.app/Contents/MacOS/op-ssh-sign"))
		}
	case "linux":
		candidates = []string{"/opt/1Password/op-ssh-sign"}
	case "windows":
		for _, base := range []string{os.Getenv("LOCALAPPDATA"), os.Getenv("ProgramFiles")} {
			if base != "" {
				candidates = append(candidates, filepath.Join(base, "1Password", "app", "8", "op-ssh-sign.exe"))
			}
		}
		if base := os.Getenv("LOCALAPPDATA"); base != "" {
			// 1Password from the Microsoft Store: an app execution alias
			candidates = append(candidates, filepath.Join(base, "Microsoft", "WindowsApps", "op-ssh-sign.exe"))
		}
	}
	for _, c := range candidates {
		if fileExists(c) {
			return c
		}
	}
	return sshKeygen()
}

// sshKeygen prefers Windows' own OpenSSH: Git for Windows' ssh-keygen cannot
// reach named-pipe agents.
func sshKeygen() string {
	if runtime.GOOS == "windows" {
		if root := os.Getenv("SystemRoot"); root != "" {
			p := filepath.Join(root, "System32", "OpenSSH", "ssh-keygen.exe")
			if fileExists(p) {
				return p
			}
		}
	}
	if p, err := lookPath("ssh-keygen"); err == nil {
		return p
	}
	return "ssh-keygen"
}

const signUsage = "usage: silo-agent sign [status]   (git runs silo-agent itself as gpg.ssh.program)"

// cmdSign shows how commit signing is set up and the git lines to use it.
func cmdSign(e *env, args []string) error {
	if len(args) > 1 || len(args) == 1 && args[0] != "status" {
		return usageError{signUsage}
	}
	cfg, err := config.Load(e.dir)
	if err != nil {
		return err
	}
	return e.printSignSetup(cfg)
}

func (e *env) printSignSetup(cfg config.Config) error {
	exe, home, err := e.selfCommand()
	if err != nil {
		return err
	}
	fallback, ferr := signFallback(cfg)
	if ferr != nil {
		fallback = ferr.Error()
	}
	key := "the best phone key (set sign_key in config.json to choose)"
	if cfg.SignKey != "" {
		key = cfg.SignKey
	}
	e.printf("Commit signing with silo-agent as git's signer:\n")
	e.printf("  away (no input for %s): signed on the phone with %s\n", cfg.AwayThreshold(), key)
	e.printf("  at the computer:        %s (sign_fallback in config.json)\n", fallback)
	e.printf("  user.signingkey is a phone key: always the phone\n\n")
	e.printf("  git config --global gpg.format ssh\n")
	e.printf("  git config --global gpg.ssh.program %s\n", programArg(runtime.GOOS, exe))
	e.printf("  git config --global commit.gpgsign true\n")
	if home != "" {
		e.printf("\n  git runs it without --home: export SILO_HOME=%s for git as well.\n", shQuote(home))
	}
	e.printf("\nAdd the phone key to GitHub / GitLab as a *signing* key too (`silo-agent keys`),\n")
	e.printf("or commits signed while you are away show as unverified.\n")
	return nil
}
