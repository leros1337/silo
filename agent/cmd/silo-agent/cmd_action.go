package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"text/tabwriter"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/leros1337/silo/agent/internal/actions"
	"github.com/leros1337/silo/agent/internal/listener"
	"github.com/leros1337/silo/agent/internal/sshagent"
	"github.com/leros1337/silo/agent/internal/store"
	"github.com/leros1337/silo/proto/go/msg"
)

const actionUsage = `usage: silo-agent action <command>

  add NAME --ssh DEST [flags] -- COMMAND...         run COMMAND on an SSH server
  add NAME --git DIR [--remote R] [flags] -- git pull|fetch|push [ARGS...]
                                                    run git in DIR against its SSH remote
      --key NAME|SHA256:...   phone key that logs in (default: the only one)
      --host-key 'TYPE BASE64'  pin this server host key instead of known_hosts
      --timeout 10m           time limit for a run, approval included
      --max-logins N          SSH logins one run may make (default 1 for ssh, 3 for git)
  run NAME [--json]           run it: the phone shows the command, you approve the login
  list                        list actions
  show NAME                   details, and the authorized_keys line that pins the command
  remove NAME                 delete it

Actions run in the agent, with a one-shot agent socket that offers only the
action's key, and without your ssh config. See PROTOCOL.md §4.1.1.`

// actionResolver resolves ssh / git settings for `action add` (replaced in tests).
var actionResolver = actions.Resolver{}

// exitCode ends the program with a given status and no extra message.
type exitCode int

func (c exitCode) Error() string { return fmt.Sprintf("exit status %d", int(c)) }

func cmdAction(e *env, args []string) error {
	if len(args) == 0 {
		return usageError{actionUsage}
	}
	switch args[0] {
	case "add":
		return actionAdd(e, args[1:])
	case "run":
		return actionRun(e, args[1:])
	case "list", "ls":
		return actionList(e)
	case "show":
		if len(args) != 2 {
			return usageError{"usage: silo-agent action show NAME"}
		}
		return actionShow(e, args[1])
	case "remove", "rm":
		if len(args) != 2 {
			return usageError{"usage: silo-agent action remove NAME"}
		}
		ok, err := e.actions().Remove(args[1])
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("no action %q", args[1])
		}
		e.printf("Removed action %s.\n", args[1])
		return nil
	case "help", "-h", "--help":
		fmt.Fprintln(e.stdout, actionUsage)
		return nil
	}
	return usageError{actionUsage}
}

func (e *env) actions() *actions.Store { return &actions.Store{Path: e.paths().Actions()} }

func actionAdd(e *env, args []string) error {
	fs := newFlags(e, "action add")
	sshDest := fs.String("ssh", "", "SSH destination (as you would pass to ssh)")
	gitDir := fs.String("git", "", "git repository directory")
	remote := fs.String("remote", "origin", "git remote")
	keySel := fs.String("key", "", "phone key name or SHA256 fingerprint")
	hostKey := fs.String("host-key", "", "server host key, 'TYPE BASE64'")
	timeout := fs.Duration("timeout", 0, "time limit for a run")
	maxLogins := fs.Int("max-logins", 0, "SSH logins per run")
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return usageError{actionUsage}
	}
	name := args[0]
	if err := parse(fs, args[1:]); err != nil {
		return err
	}
	argv := fs.Args()
	if len(argv) == 0 || (*sshDest == "") == (*gitDir == "") {
		return usageError{actionUsage}
	}
	if !msg.ValidActionName(name) {
		return usageError{fmt.Sprintf("action name %q: use 1-64 of a-z 0-9 . _ - (starting with a letter or digit)", name)}
	}
	if *gitDir != "" && (len(argv) < 2 || argv[0] != "git") {
		return usageError{"a git action runs `git pull|fetch|push ...` (the repository is --git DIR)"}
	}

	st, err := store.Open(e.paths().Phones())
	if err != nil {
		return err
	}
	phone, key, err := pickKey(st.Phones(), *keySel)
	if err != nil {
		return err
	}
	a, err := actionResolver.Build(actions.Spec{Name: name, SSH: *sshDest, GitDir: *gitDir, Remote: *remote,
		Argv: argv, Key: key.Blob, HostKey: *hostKey, Timeout: *timeout, MaxLogins: *maxLogins})
	if err != nil {
		return err
	}
	if err := e.actions().Add(a); err != nil {
		return err
	}
	e.printf("Added action %s.\n\n", a.Name)
	printAction(e, a, phone, key)
	e.printf("\nRun it with:  silo-agent action run %s\n", a.Name)
	if !phone.Supports(msg.FeatureAction) {
		fmt.Fprintf(e.stderr, "\nNote: %s does not show action details yet (update the Silo app); until then it shows a plain login.\n", phone.Name)
	}
	if line, err := actions.AuthorizedKeysLine(a); err == nil {
		e.printf("\nOptional: to make the server run only this command with this key, use this line for the\n"+
			"key in %s's ~/.ssh/authorized_keys on %s (the key then can't open a shell, so use a separate\n"+
			"key for normal logins):\n\n  %s\n", a.User, a.Host, line)
	}
	return nil
}

// pickKey finds the phone key named or fingerprinted by sel; with no sel,
// the only paired key.
func pickKey(phones []store.Phone, sel string) (store.Phone, store.Key, error) {
	type hit struct {
		p store.Phone
		k store.Key
	}
	var all, match []hit
	for _, p := range phones {
		for _, k := range p.Keys {
			pk, err := ssh.ParsePublicKey(k.Blob)
			if err != nil {
				continue
			}
			h := hit{p, k}
			all = append(all, h)
			if sel != "" && (strings.EqualFold(k.Name, sel) || ssh.FingerprintSHA256(pk) == sel) {
				match = append(match, h)
			}
		}
	}
	if len(all) == 0 {
		return store.Phone{}, store.Key{}, errors.New("no paired phone has a key yet; pair one first (silo-agent pair)")
	}
	if sel == "" {
		match = all
	}
	switch len(match) {
	case 1:
		return match[0].p, match[0].k, nil
	case 0:
		return store.Phone{}, store.Key{}, fmt.Errorf("no key %q (see silo-agent keys)", sel)
	}
	var names []string
	for _, h := range match {
		pk, _ := ssh.ParsePublicKey(h.k.Blob)
		names = append(names, fmt.Sprintf("%s (%s, %s)", h.k.Name, h.p.Name, ssh.FingerprintSHA256(pk)))
	}
	return store.Phone{}, store.Key{}, usageError{"choose the key with --key NAME or --key SHA256:...: " + strings.Join(names, "; ")}
}

func describeTarget(a actions.Action) string {
	if a.Via == actions.ViaGit {
		return fmt.Sprintf("git in %s via %s@%s", a.Dir, a.User, a.Host)
	}
	return fmt.Sprintf("ssh %s@%s", a.User, a.Host)
}

func printAction(e *env, a actions.Action, phone store.Phone, key store.Key) {
	w := tabwriter.NewWriter(e.stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintf(w, "  name:\t%s\n", a.Name)
	if a.Via == actions.ViaGit {
		fmt.Fprintf(w, "  runs:\t%s  (in %s)\n", actions.RemoteCommand(a.Argv), a.Dir)
		fmt.Fprintf(w, "  remote:\t%s@%s (%s port %d)\n", a.User, a.Host, a.Hostname, a.Port)
	} else {
		fmt.Fprintf(w, "  runs:\t%s\n", actions.RemoteCommand(a.Argv))
		fmt.Fprintf(w, "  on:\t%s@%s (%s port %d)\n", a.User, a.Host, a.Hostname, a.Port)
	}
	if pk, err := a.HostPublicKey(); err == nil {
		fmt.Fprintf(w, "  host key:\t%s (%s, pinned)\n", ssh.FingerprintSHA256(pk), pk.Type())
	}
	if pk, err := ssh.ParsePublicKey(a.Key); err == nil {
		label := ssh.FingerprintSHA256(pk)
		if phone.Name != "" {
			label = fmt.Sprintf("%s (%s, %s)", key.Name, phone.Name, label)
		}
		fmt.Fprintf(w, "  key:\t%s\n", label)
	}
	fmt.Fprintf(w, "  limits:\t%s, %d login(s) per run\n", a.RunTimeout(), a.Logins())
	_ = w.Flush()
}

func actionList(e *env) error {
	list, err := e.actions().List()
	if err != nil {
		return err
	}
	if len(list) == 0 {
		e.printf("No actions. Add one with silo-agent action add (see silo-agent action help).\n")
		return nil
	}
	w := tabwriter.NewWriter(e.stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "NAME\tTARGET\tCOMMAND")
	for _, a := range list {
		fmt.Fprintf(w, "%s\t%s\t%s\n", a.Name, describeTarget(a), actions.RemoteCommand(a.Argv))
	}
	return w.Flush()
}

func actionShow(e *env, name string) error {
	a, ok, err := e.actions().Get(name)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("no action %q", name)
	}
	var phone store.Phone
	var key store.Key
	if st, err := store.Open(e.paths().Phones()); err == nil {
		if p, k, ok := st.FindKey(a.Key); ok {
			phone, key = p, k
		}
	}
	printAction(e, a, phone, key)
	if phone.ID == "" {
		e.printf("\nNo paired phone holds this key any more: the action can't run.\n")
	}
	if line, err := actions.AuthorizedKeysLine(a); err == nil {
		e.printf("\nauthorized_keys line that pins the command:\n  %s\n", line)
	}
	return nil
}

func actionRun(e *env, args []string) error {
	fs := newFlags(e, "action run")
	asJSON := fs.Bool("json", false, "print the result as JSON")
	// Flags may come before or after NAME: parsing stops at the name, so parse
	// what follows it again.
	if err := parse(fs, args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return usageError{"usage: silo-agent action run NAME [--json]"}
	}
	name := fs.Arg(0)
	if err := parse(fs, fs.Args()[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return usageError{"usage: silo-agent action run NAME [--json]"}
	}
	cfg, _, err := e.load(false)
	if err != nil {
		return err
	}
	// Advice only; the agent decides with its own copy.
	if a, ok, err := e.actions().Get(name); err == nil && ok {
		if st, err := store.Open(e.paths().Phones()); err == nil {
			if p, _, ok := st.FindKey(a.Key); ok {
				fmt.Fprintf(e.stderr, "silo: %s: waiting for approval on %s\n", name, p.Name)
				if !p.Supports(msg.FeatureAction) {
					fmt.Fprintf(e.stderr, "silo: %s does not show action details yet (update the Silo app): it shows a plain login to %s\n", p.Name, a.Host)
				}
			}
		}
	}
	c, err := listener.Dial(cfg.AgentAddress(), 5*time.Second)
	if err != nil {
		return fmt.Errorf("the agent is not running (silo-agent start, or silo-agent service install): %v", err)
	}
	defer c.Close()
	raw, err := sshagent.RunAction(c, name)
	if err != nil {
		return err
	}
	var res actions.Result
	if err := json.Unmarshal(raw, &res); err != nil {
		return fmt.Errorf("bad reply from the agent: %w", err)
	}
	if *asJSON {
		e.printf("%s\n", raw)
	} else {
		_, _ = e.stdout.Write(res.Output)
		if res.Truncated {
			fmt.Fprintf(e.stderr, "silo: %s: output truncated to its last %d bytes\n", name, len(res.Output))
		}
		if res.Error != "" {
			fmt.Fprintf(e.stderr, "silo-agent: action %s: %s\n", name, res.Error)
		}
	}
	switch {
	case res.Exit == 0:
		return nil
	case res.Exit < 0 || res.Exit > 255:
		return exitCode(255)
	default:
		return exitCode(res.Exit)
	}
}
