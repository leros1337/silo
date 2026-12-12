// Command silo-agent is the desktop half of Silo: an SSH agent whose keys live
// in an iPhone Secure Enclave.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"syscall"

	"golang.org/x/term"

	"github.com/leros1337/silo/agent/internal/actions"
	"github.com/leros1337/silo/agent/internal/config"
	"github.com/leros1337/silo/agent/internal/identity"
	"github.com/leros1337/silo/agent/internal/secretstore"
	"github.com/leros1337/silo/proto/go/proto"
)

var version = "dev" // set with -ldflags "-X main.version=..."

const usage = `usage: silo-agent [--home DIR] <command> [flags]

commands:
  init      create the desktop identity and config, check the relay (default: public relay)
  start     run the agent daemon in the foreground (SSH agent + inbox + relay connection)
  restart   restart the agent started at login (see service), e.g. after an update or config change
  pair      pair a phone (shows a QR code)
  status    show configuration, daemon and paired phones
  keys      print public keys and git / ssh setup hints
  unpair    remove a paired phone: unpair <phone id or name>
  relay     change relays without re-pairing: relay set <url [url...] | off>
            | add <url> | remove <url>  (first = primary, up to 2 backups)
  action    named commands that need an SSH login; the phone shows the command:
            action add | run | list | show | remove  (see: action help)
  notify    desktop notifications for sign requests: notify [status | on | off | test]
  service   start at login: service install [--set-env] | uninstall | status | restart
  update    install the latest signed release, or run brew / winget for their installs (--check only reports)
  ssh-config  point ~/.ssh/config at the agent: ssh-config install [--host P]... [--when-away [--idle 60s]]
            | uninstall | status  (--when-away: only while you are away; your other agent otherwise)
  away      exit 0 when you are away (no keyboard / mouse input) and the agent runs: away [--idle 60s] [-v]
  sign      commit signing on the phone when you are away: prints the git setup
            (git runs silo-agent as gpg.ssh.program, like ssh-keygen -Y sign)
  path      put silo-agent on PATH: path install | uninstall | status [--dir DIR]
            (Windows: user PATH; elsewhere: a link in ~/.local/bin)
  version   print the version (also --version or -v)

--home overrides the config directory (also $SILO_HOME).
`

func main() {
	// Hidden: git's ssh for actions on Windows (see actions.SSHPipe).
	if len(os.Args) > 1 && os.Args[1] == actions.SSHPipeCommand {
		os.Exit(actions.SSHPipe(os.Args[2:], os.Stdin, os.Stdout, os.Stderr))
	}
	// git's gpg.ssh.program: called like ssh-keygen (see cmd_sign.go).
	if len(os.Args) > 1 && os.Args[1] == "-Y" {
		dir, err := config.Dir()
		if err != nil {
			fmt.Fprintln(os.Stderr, "silo-agent:", err)
			os.Exit(255)
		}
		os.Exit(runKeygen(dir, os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
	}
	os.Exit(runMain(os.Args[1:], os.Stdout, os.Stderr))
}

// env is what every subcommand gets.
type env struct {
	dir    string
	stdin  io.Reader
	isTTY  bool // stdin is a terminal (pair asks the user to compare codes)
	stdout io.Writer
	stderr io.Writer
}

// stdinReader / stdinIsTTY are replaced in tests.
var (
	stdinReader io.Reader = os.Stdin
	stdinIsTTY            = func() bool { return term.IsTerminal(int(os.Stdin.Fd())) }
)

func (e *env) paths() config.Paths { return config.Paths{Dir: e.dir} }

func (e *env) printf(format string, a ...any) { fmt.Fprintf(e.stdout, format, a...) }

func runMain(args []string, stdout, stderr io.Writer) int {
	global := flag.NewFlagSet("silo-agent", flag.ContinueOnError)
	global.SetOutput(stderr)
	global.Usage = func() { fmt.Fprint(stderr, usage) }
	home := global.String("home", "", "config directory")
	showVersion := global.Bool("version", false, "print the version and exit")
	global.BoolVar(showVersion, "v", false, "print the version and exit")
	if err := global.Parse(args); err != nil {
		return 2
	}
	if *showVersion {
		// Before any config lookup: works on a machine that was never set up
		// (package validators run exactly this).
		_ = cmdVersion(&env{stdout: stdout, stderr: stderr}, nil)
		return 0
	}
	rest := global.Args()
	if len(rest) == 0 {
		// Asking for nothing is asking for help (and package validators
		// such as winget's launch the binary exactly like this).
		fmt.Fprint(stdout, usage)
		return 0
	}
	dir := *home
	if dir == "" {
		d, err := config.Dir()
		if err != nil {
			fmt.Fprintln(stderr, "silo-agent:", err)
			return 1
		}
		dir = d
	}
	e := &env{dir: dir, stdin: stdinReader, isTTY: stdinIsTTY(), stdout: stdout, stderr: stderr}
	cmds := map[string]func(*env, []string) error{
		"init": cmdInit, "start": cmdStart, "run": cmdStart, "restart": cmdRestart, "pair": cmdPair, "status": cmdStatus,
		"keys": cmdKeys, "unpair": cmdUnpair, "version": cmdVersion, "service": cmdService,
		"update": cmdUpdate, "ssh-config": cmdSSHConfig, "path": cmdPath,
		"relay": cmdRelay, "action": cmdAction, "notify": cmdNotify,
		"away": cmdAway, "sign": cmdSign,
	}
	cmd, ok := cmds[rest[0]]
	if !ok {
		fmt.Fprintf(stderr, "silo-agent: unknown command %q\n\n%s", rest[0], usage)
		return 2
	}
	if err := cmd(e, rest[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		var code exitCode
		if errors.As(err, &code) {
			return int(code)
		}
		var ue usageError
		if errors.As(err, &ue) {
			fmt.Fprintln(stderr, "silo-agent:", err)
			return 2
		}
		fmt.Fprintln(stderr, "silo-agent:", err)
		return 1
	}
	return 0
}

type usageError struct{ msg string }

func (u usageError) Error() string { return u.msg }

func newFlags(e *env, name string) *flag.FlagSet {
	fs := flag.NewFlagSet("silo-agent "+name, flag.ContinueOnError)
	fs.SetOutput(e.stderr)
	return fs
}

func parse(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return usageError{err.Error()}
	}
	return nil
}

// load reads config.json and the identity. A missing identity is an error
// unless create is set.
func (e *env) load(create bool) (config.Config, *proto.Identity, error) {
	cfg, err := config.Load(e.dir)
	if err != nil {
		return config.Config{}, nil, err
	}
	e.warnRelays(cfg)
	id, _, _, err := e.loadIdentity(cfg, create, e.cliLogger())
	return cfg, id, err
}

// warnRelays reports backup relays config.json lists but Load left out.
func (e *env) warnRelays(cfg config.Config) {
	for _, w := range cfg.RelayWarnings {
		fmt.Fprintf(e.stderr, "warning: config.json: %s (fix with `silo-agent relay set`)\n", w)
	}
}

// cliLogger reports identity migration / fallback warnings for one-shot
// commands on stderr.
func (e *env) cliLogger() *slog.Logger { return newLogger(e.stderr, "info", "text") }

// backend resolves the configured identity store.
func (e *env) backend(cfg config.Config) (secretstore.Resolved, error) {
	def, err := config.DefaultDir()
	if err != nil {
		def = ""
	}
	return secretstore.Resolve(cfg.IdentityStore, e.dir, def)
}

// loadIdentity loads (or, with create, creates) the identity from the
// configured OS store, migrating a plaintext identity.json if present.
func (e *env) loadIdentity(cfg config.Config, create bool, log *slog.Logger) (*proto.Identity, secretstore.Backend, identity.Status, error) {
	r, err := e.backend(cfg)
	if err != nil {
		return nil, nil, "", err
	}
	blocked := ""
	if r.Fallback {
		log.Warn(r.Warning)
		blocked = r.Warning + ` (set "identity_store": "file" to create one there anyway)`
	}
	id, st, err := identity.Load(identity.Options{Backend: r.Backend, LegacyPath: e.paths().Identity(),
		Create: create, CreateBlocked: blocked, Log: log})
	if errors.Is(err, identity.ErrNoIdentity) {
		err = fmt.Errorf("no identity in %s; run `silo-agent init` first", r.Backend.Location())
	}
	return id, r.Backend, st, err
}

func signalContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

func newLogger(w io.Writer, level, format string) *slog.Logger {
	var l slog.Level
	switch strings.ToLower(level) {
	case "debug":
		l = slog.LevelDebug
	case "warn":
		l = slog.LevelWarn
	case "error":
		l = slog.LevelError
	default:
		l = slog.LevelInfo
	}
	opts := &slog.HandlerOptions{Level: l}
	if format == "json" {
		return slog.New(slog.NewJSONHandler(w, opts))
	}
	return slog.New(slog.NewTextHandler(w, opts))
}

func cmdVersion(e *env, _ []string) error {
	v := version
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			if s.Key == "vcs.revision" && len(s.Value) >= 12 {
				v += " (" + s.Value[:12] + ")"
			}
		}
	}
	e.printf("silo-agent %s\n", v)
	return nil
}
