package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime"
	"strings"
	"time"

	"golang.org/x/crypto/ssh/agent"

	"github.com/leros1337/silo/agent/internal/config"
	"github.com/leros1337/silo/agent/internal/daemon"
	"github.com/leros1337/silo/agent/internal/listener"
	"github.com/leros1337/silo/agent/internal/sshwire"
	"github.com/leros1337/silo/agent/internal/store"
)

type keyStatus struct {
	Name        string `json:"name"`
	Policy      string `json:"policy"`
	Fingerprint string `json:"fingerprint"`
}

type phoneStatus struct {
	ID       string      `json:"id"`
	Name     string      `json:"name"`
	APNsEnv  string      `json:"apns_env"`
	PairedAt time.Time   `json:"paired_at"`
	Keys     []keyStatus `json:"keys"`
}

type statusReport struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	ConfigDir string `json:"config_dir"`
	Identity  struct {
		Store    string `json:"store"`
		Location string `json:"location"`
	} `json:"identity"`
	Relay string `json:"relay,omitempty"`
	Agent struct {
		Address string `json:"address"`
		Running bool   `json:"running"`
		Keys    int    `json:"keys"`
	} `json:"agent"`
	Inbox struct {
		Endpoints []string `json:"endpoints"`
		Reachable string   `json:"reachable,omitempty"`
		// Live: endpoints reported by the running daemon (else computed now).
		Live bool `json:"live"`
	} `json:"inbox"`
	Phones []phoneStatus `json:"phones"`
}

func cmdStatus(e *env, args []string) error {
	fs := newFlags(e, "status")
	asJSON := fs.Bool("json", false, "machine-readable output")
	if err := parse(fs, args); err != nil {
		return err
	}
	cfg, err := config.Load(e.dir)
	if err != nil {
		return err
	}
	id, backend, _, err := e.loadIdentity(cfg, false, e.cliLogger())
	if err != nil {
		return err
	}
	st, err := store.Open(e.paths().Phones())
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var r statusReport
	r.ID, r.Name, r.ConfigDir, r.Relay = id.ID(), cfg.Name, e.dir, cfg.RelayURL
	r.Identity.Store, r.Identity.Location = backend.Name(), backend.Location()
	r.Agent.Address = cfg.AgentAddress()
	if c, err := listener.Dial(r.Agent.Address, time.Second); err == nil {
		if keys, err := agent.NewClient(c).List(); err == nil {
			r.Agent.Running, r.Agent.Keys = true, len(keys)
		}
		_ = c.Close()
	}
	if s, err := daemon.ReadState(e.paths().State()); err == nil && r.Agent.Running {
		r.Inbox.Endpoints, r.Inbox.Live = s.Endpoints, true
	} else if in, err := daemon.ResolveInbox(ctx, cfg, daemon.DefaultDiscover); err == nil {
		r.Inbox.Endpoints = in.Endpoints
	}
	if len(r.Inbox.Endpoints) > 0 {
		r.Inbox.Reachable, _ = firstHealthy(ctx, r.Inbox.Endpoints, id.ID())
	}
	for _, p := range st.Phones() {
		ps := phoneStatus{ID: p.ID, Name: p.Name, APNsEnv: p.APNsEnv, PairedAt: p.PairedAt}
		for _, k := range p.Keys {
			ps.Keys = append(ps.Keys, keyStatus{Name: k.Name, Policy: k.Policy, Fingerprint: sshwire.Fingerprint(k.Blob)})
		}
		r.Phones = append(r.Phones, ps)
	}

	if *asJSON {
		enc := json.NewEncoder(e.stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(r)
	}
	e.printf("Silo desktop %q\n", r.Name)
	e.printf("  id:      %s\n  config:  %s\n", r.ID, r.ConfigDir)
	e.printf("  identity: %s (%s)\n", r.Identity.Store, r.Identity.Location)
	if r.Relay == "" {
		e.printf("  relay:   not configured\n")
	} else {
		e.printf("  relay:   %s\n", r.Relay)
	}
	if r.Agent.Running {
		e.printf("  agent:   %s (running, %d key(s))\n", r.Agent.Address, r.Agent.Keys)
	} else {
		e.printf("  agent:   %s (not running; start `silo-agent run`)\n", r.Agent.Address)
	}
	source := "computed now"
	if r.Inbox.Live {
		source = "live"
	}
	switch {
	case len(r.Inbox.Endpoints) == 0 && r.Inbox.Live:
		e.printf("  inbox:   no direct endpoint right now (live; waiting for Tailscale, phones use the relay)\n")
	case len(r.Inbox.Endpoints) == 0:
		e.printf("  inbox:   no direct endpoint (Tailscale not found and listen_addr unset)\n")
	case r.Inbox.Reachable != "":
		e.printf("  inbox:   %s (%s, reachable)\n", strings.Join(r.Inbox.Endpoints, ", "), source)
	default:
		e.printf("  inbox:   %s (%s, not reachable)\n", strings.Join(r.Inbox.Endpoints, ", "), source)
	}
	e.printf("\nPaired phones (%d):\n", len(r.Phones))
	if len(r.Phones) == 0 {
		e.printf("  none; run `silo-agent pair`\n")
	}
	for _, p := range r.Phones {
		e.printf("  %s  id=%s  paired=%s  apns=%s\n", p.Name, p.ID, p.PairedAt.Local().Format("2006-01-02 15:04"), p.APNsEnv)
		for _, k := range p.Keys {
			e.printf("    - %s  %s  (%s)\n", k.Name, k.Fingerprint, k.Policy)
		}
	}
	return nil
}

func cmdUnpair(e *env, args []string) error {
	fs := newFlags(e, "unpair")
	if err := parse(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usageError{"usage: silo-agent unpair <phone id or name>"}
	}
	st, err := store.Open(e.paths().Phones())
	if err != nil {
		return err
	}
	want := fs.Arg(0)
	for _, p := range st.Phones() {
		if p.ID == want || p.Name == want {
			if _, err := st.Remove(p.ID); err != nil {
				return err
			}
			e.printf("Removed %q (%s). Its keys are no longer offered by this agent.\n", p.Name, p.ID)
			return nil
		}
	}
	return fmt.Errorf("no paired phone %q", want)
}

func cmdKeys(e *env, args []string) error {
	fs := newFlags(e, "keys")
	email := fs.String("email", "you@example.com", "principal for the allowed_signers line")
	only := fs.String("key", "", "key name to use for the setup hints (default: the first key)")
	if err := parse(fs, args); err != nil {
		return err
	}
	cfg, err := config.Load(e.dir)
	if err != nil {
		return err
	}
	st, err := store.Open(e.paths().Phones())
	if err != nil {
		return err
	}
	return renderKeys(e.stdout, st.Phones(), *email, *only, cfg, runtime.GOOS)
}

// authorizedKey renders "ecdsa-sha2-nistp256 AAAA…[ comment]".
func authorizedKey(blob []byte, comment string) string {
	alg, err := sshwire.KeyType(blob)
	if err != nil {
		alg = sshwire.KeyAlgorithm
	}
	s := alg + " " + base64.StdEncoding.EncodeToString(blob)
	comment = strings.Join(strings.Fields(comment), " ") // no newlines / control whitespace
	if comment != "" {
		s += " " + comment
	}
	return s
}

func renderKeys(w io.Writer, phones []store.Phone, email, only string, cfg config.Config, goos string) error {
	p := func(format string, a ...any) { fmt.Fprintf(w, format, a...) }
	// The setup hints use the named key, else the first P-256 key (ML-DSA
	// keys do not work with stock OpenSSH / GitHub), else the first key.
	var hint, fallback []byte
	n := 0
	for _, ph := range phones {
		for _, k := range ph.Keys {
			alg, err := sshwire.ValidateKeyBlob(k.Blob)
			if err != nil {
				continue
			}
			n++
			p("# %s on %s (%s, %s)\n", k.Name, ph.Name, k.Policy, sshwire.Fingerprint(k.Blob))
			if alg == sshwire.MLDSA87Algorithm {
				p("# warning: %s\n", sshwire.MLDSA87Warning)
			}
			p("%s\n\n", authorizedKey(k.Blob, k.Name))
			switch {
			case only != "":
				if hint == nil && only == k.Name {
					hint = k.Blob
				}
			case hint == nil && alg == sshwire.KeyAlgorithm:
				hint = k.Blob
			case fallback == nil:
				fallback = k.Blob
			}
		}
	}
	if hint == nil && only == "" {
		hint = fallback
	}
	if n == 0 {
		return errors.New("no paired phones with keys; run `silo-agent pair`")
	}
	if hint == nil {
		return fmt.Errorf("no key named %q", only)
	}
	key := authorizedKey(hint, "")
	p("Add the lines above to ~/.ssh/authorized_keys on servers, or to GitHub / GitLab as SSH keys\n")
	p("(add the same key again as a *signing* key for verified commits).\n\n")
	p("allowed_signers line (for `git log --show-signature` / ssh-keygen -Y verify):\n\n")
	p("  %s namespaces=\"git\" %s\n\n", email, key)
	p("Git commit signing:\n\n")
	p("  git config --global gpg.format ssh\n")
	p("  git config --global user.signingkey \"key::%s\"\n", key)
	p("  git config --global commit.gpgsign true\n")
	p("  git config --global tag.gpgsign true\n")
	p("  git config --global gpg.ssh.allowedSignersFile ~/.config/git/allowed_signers\n\n")
	p("Point OpenSSH at the agent:\n\n")
	if goos == "windows" {
		p("  setx SSH_AUTH_SOCK %s\n", cfg.PipeName)
		p("  git config --global core.sshCommand \"C:/Windows/System32/OpenSSH/ssh.exe\"\n")
		p("  git config --global gpg.ssh.program \"C:/Windows/System32/OpenSSH/ssh-keygen.exe\"\n")
		p("\n  (or set pipe_name to %s in config.json, after disabling the\n", config.OpenSSHPipeName)
		p("   \"OpenSSH Authentication Agent\" service, so no SSH_AUTH_SOCK is needed)\n")
	} else {
		p("  export SSH_AUTH_SOCK=%q   # add to ~/.zshrc or ~/.bashrc\n", cfg.SocketPath)
		p("\n  or per host in ~/.ssh/config:\n\n    Host *\n      IdentityAgent %q\n", cfg.SocketPath)
	}
	return nil
}
