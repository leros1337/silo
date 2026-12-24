package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh/agent"

	"github.com/leros1337/silo/agent/internal/config"
	"github.com/leros1337/silo/agent/internal/daemon"
	"github.com/leros1337/silo/agent/internal/listener"
	"github.com/leros1337/silo/agent/internal/relay"
	"github.com/leros1337/silo/agent/internal/relaymove"
	"github.com/leros1337/silo/agent/internal/store"
	"github.com/leros1337/silo/agent/internal/tombstone"
	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/proto"
	"github.com/leros1337/silo/proto/go/relayapi"
	"github.com/leros1337/silo/proto/go/sshwire"
)

type keyStatus struct {
	Name        string `json:"name"`
	Policy      string `json:"policy"`
	Timed       bool   `json:"timed,omitempty"`
	Storage     string `json:"storage,omitempty"`
	Fingerprint string `json:"fingerprint"`
}

// keyLabel is "<policy label>" plus the software-key warning (§4.4).
func keyLabel(policy string, timed bool, storage string) string {
	label := msg.KeyPolicyLabel(policy, timed)
	if msg.IsSoftware(storage) {
		return label + ", " + msg.SoftwareKeyLabel
	}
	return label
}

type phoneStatus struct {
	ID          string      `json:"id"`
	Name        string      `json:"name"`
	Fingerprint string      `json:"fingerprint"`
	Push        bool        `json:"push_grant"`
	PairedAt    time.Time   `json:"paired_at"`
	Keys        []keyStatus `json:"keys"`
}

type relayStatus struct {
	URL   string         `json:"url,omitempty"`
	Role  string         `json:"role,omitempty"` // primary | backup
	Info  *relayapi.Info `json:"info,omitempty"`
	Error string         `json:"error,omitempty"`
	// WebSocket is the running agent's connection: connected |
	// disconnected; empty when the agent is not running.
	WebSocket string `json:"websocket,omitempty"`
}

type statusReport struct {
	ID          string `json:"id"`
	Fingerprint string `json:"fingerprint"`
	Name        string `json:"name"`
	ConfigDir   string `json:"config_dir"`
	Identity    struct {
		Store    string `json:"store"`
		Location string `json:"location"`
	} `json:"identity"`
	// Relay is the primary (kept for v1.1 consumers); Relays lists all.
	Relay  relayStatus   `json:"relay"`
	Relays []relayStatus `json:"relays,omitempty"`
	// RelayWarnings: backup relays in config.json that are not used.
	RelayWarnings []string `json:"relay_warnings,omitempty"`
	Agent         struct {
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
	// Tombstones are unpaired phones still to be told (pair_revoke).
	Tombstones []tombstone.Tombstone `json:"tombstones,omitempty"`
	RelayMoves []relaymove.Move      `json:"relay_moves,omitempty"`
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
	r.ID, r.Name, r.ConfigDir = id.ID(), cfg.Name, e.dir
	r.RelayWarnings = cfg.RelayWarnings
	r.Fingerprint = msg.Fingerprint(id.SigPublic())
	for i, u := range cfg.Relays() {
		rs := relayStatus{URL: u, Role: "backup"}
		if i == 0 {
			rs.Role = "primary"
		}
		if info, err := relayInfoFunc(ctx, u); err != nil {
			rs.Error = err.Error()
		} else {
			rs.Info = &info
		}
		r.Relays = append(r.Relays, rs)
	}
	if len(r.Relays) > 0 {
		r.Relay = r.Relays[0]
	}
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
		setWebSockets(r.Relays, s.Relays)
		if len(r.Relays) > 0 {
			r.Relay = r.Relays[0]
		}
	} else if in, err := daemon.ResolveInbox(ctx, cfg, daemon.DefaultDiscover); err == nil {
		r.Inbox.Endpoints = in.Endpoints
	}
	if len(r.Inbox.Endpoints) > 0 {
		r.Inbox.Reachable, _ = firstHealthy(ctx, r.Inbox.Endpoints, id.ID())
	}
	r.Tombstones, _ = (&tombstone.Store{Path: e.paths().Tombstones()}).List()
	r.RelayMoves, _ = (&relaymove.Store{Path: e.paths().RelayMoves()}).List()
	for _, p := range st.Phones() {
		ps := phoneStatus{ID: p.ID, Name: p.Name, Fingerprint: msg.Fingerprint(p.Sig), Push: p.Grant != nil, PairedAt: p.PairedAt}
		for _, k := range p.Keys {
			ps.Keys = append(ps.Keys, keyStatus{Name: k.Name, Policy: k.Policy, Timed: k.Timed, Storage: k.Storage, Fingerprint: sshwire.Fingerprint(k.Blob)})
		}
		r.Phones = append(r.Phones, ps)
	}

	if *asJSON {
		enc := json.NewEncoder(e.stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(r)
	}
	e.printf("Silo desktop %q\n", r.Name)
	e.printf("  id:      %s\n  fingerprint: %s\n  config:  %s\n", r.ID, r.Fingerprint, r.ConfigDir)
	e.printf("  identity: %s (%s)\n", r.Identity.Store, r.Identity.Location)
	if len(r.Relays) == 0 {
		e.printf("  relay:   not configured\n")
	}
	for _, w := range r.RelayWarnings {
		e.printf("  warning: config.json: %s (fix with `silo-agent relay set`)\n", w)
	}
	for _, rs := range r.Relays {
		var parts []string
		if len(r.Relays) > 1 {
			parts = append(parts, rs.Role)
		}
		if rs.Info != nil {
			parts = append(parts, describeRelay(*rs.Info))
		} else {
			parts = append(parts, "unreachable: "+rs.Error)
		}
		if rs.WebSocket != "" {
			parts = append(parts, "websocket "+rs.WebSocket)
		}
		e.printf("  relay:   %s (%s)\n", rs.URL, strings.Join(parts, "; "))
	}
	if r.Agent.Running {
		e.printf("  agent:   %s (running, %d key(s))\n", r.Agent.Address, r.Agent.Keys)
	} else {
		e.printf("  agent:   %s (not running; `silo-agent start` or `silo-agent service install`)\n", r.Agent.Address)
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
	if len(r.Tombstones) > 0 {
		e.printf("\nUnpaired phones still to be told (%d):\n", len(r.Tombstones))
		for _, t := range r.Tombstones {
			e.printf("  %s [%s]  unpaired=%s  attempts=%d  %s\n", t.Name, msg.Fingerprint(t.Sig),
				t.Created.Local().Format("2006-01-02 15:04"), t.Attempts, t.LastError)
		}
	}
	if len(r.RelayMoves) > 0 {
		e.printf("\nMoving to %s (%d phone(s)):\n", relaysLabel(cfg.Relays()), len(r.RelayMoves))
		for _, m := range r.RelayMoves {
			state := fmt.Sprintf("not told yet (attempts=%d: %s); retried by the agent", m.Attempts, m.LastError)
			if m.Pushed {
				state = "told; waiting for it to confirm (open Silo on the phone)"
			}
			e.printf("  %s [%s]  since=%s  via=%s  %s\n", m.Name, msg.Fingerprint(m.Sig),
				m.Created.Local().Format("2006-01-02 15:04"), strings.Join(m.ViaRelays(), ","), state)
		}
	}
	e.printf("\nPaired phones (%d):\n", len(r.Phones))
	if len(r.Phones) == 0 {
		e.printf("  none; run `silo-agent pair`\n")
	}
	for _, p := range r.Phones {
		push := "push granted"
		if !p.Push {
			push = "NO push grant: open Silo on the phone"
		}
		e.printf("  %s [%s]  id=%s  paired=%s  %s\n", p.Name, p.Fingerprint, p.ID, p.PairedAt.Local().Format("2006-01-02 15:04"), push)
		for _, k := range p.Keys {
			e.printf("    - %s  %s  (%s)\n", k.Name, k.Fingerprint, keyLabel(k.Policy, k.Timed, k.Storage))
		}
	}
	return nil
}

// setWebSockets copies the running agent's WebSocket state onto rs.
func setWebSockets(rs []relayStatus, live []daemon.RelayState) {
	for i := range rs {
		for _, l := range live {
			if !sameRelay(l.URL, rs[i].URL) {
				continue
			}
			rs[i].WebSocket = "disconnected"
			if l.Connected {
				rs[i].WebSocket = "connected"
			}
		}
	}
}

func cmdUnpair(e *env, args []string) error {
	// No flags, and no flag parsing: phone ids are random base64url and may
	// start with "-". A leading "--" is accepted and dropped.
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		fmt.Fprintln(e.stderr, "usage: silo-agent unpair <phone id or name>")
		return flag.ErrHelp
	}
	if len(args) != 1 {
		return usageError{"usage: silo-agent unpair <phone id or name>"}
	}
	cfg, id, err := e.load(false)
	if err != nil {
		return err
	}
	st, err := store.Open(e.paths().Phones())
	if err != nil {
		return err
	}
	want := args[0]
	idx := slices.IndexFunc(st.Phones(), func(p store.Phone) bool { return p.ID == want || p.Name == want })
	if idx < 0 {
		return fmt.Errorf("no paired phone %q", want)
	}
	p := st.Phones()[idx]
	gone := fmt.Sprintf("Removed %q (%s). Its keys are no longer offered by this agent.", p.Name, p.ID)
	_ = (&relaymove.Store{Path: e.paths().RelayMoves()}).Remove(p.ID)
	if p.Grant == nil || cfg.RelayURL == "" {
		if _, err := st.Remove(p.ID); err != nil {
			return err
		}
		e.printf("%s\nThere is no push path to the phone, so it was not told; it will drop the pairing when it next tries to reach this desktop.\n", gone)
		return nil
	}
	// §4.5: tell the phone with pair_revoke (inline push), keeping a
	// tombstone for the daemon to retry if that fails now.
	// Through every relay in order with failover (§6.8).
	push := func(ctx context.Context, relays []string, ph store.Phone, env *proto.Envelope) error {
		if relays == nil {
			relays = cfg.Relays()
		}
		_, err := relay.PushAny(ctx, relayClients(relays, id), ph.ID, *ph.Grant, env)
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	tombs := &tombstone.Store{Path: e.paths().Tombstones()}
	res, err := tombstone.Unpair(ctx, id, st, tombs, p.ID, cfg.Relays(), push, time.Now())
	if err != nil {
		return err
	}
	switch res {
	case tombstone.Delivered:
		e.printf("%s\nAlso told the phone (pair_revoke); it drops this desktop.\n", gone)
	case tombstone.AlreadyUnknown:
		e.printf("%s\nThe relay no longer knows the phone or its grant, so there was nobody to tell.\n", gone)
	default:
		e.printf("%s\nThe phone could not be reached now; the daemon retries telling it for 7 days (see `silo-agent status`).\n", gone)
	}
	return nil
}

func cmdKeys(e *env, args []string) error {
	fs := newFlags(e, "keys")
	email := fs.String("email", "you@example.com", "principal for the allowed_signers line")
	only := fs.String("key", "", "key name to use for the setup hints (default: the first key)")
	writePub := fs.String("write-pub", "", "write <name>.pub per key into this directory (for IdentityFile + IdentitiesOnly)")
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
	if *writePub != "" {
		return writePubFiles(e, st.Phones(), *writePub)
	}
	return renderKeys(e.stdout, st.Phones(), *email, *only, cfg, runtime.GOOS)
}

// pubFileName turns a key name into a safe file name: letters, digits, '.',
// '-' and '_' are kept, everything else becomes '_', leading dots are
// dropped (no hidden files, no "..").
func pubFileName(name string) string {
	b := []byte(name)
	for i, c := range b {
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_'
		if !ok {
			b[i] = '_'
		}
	}
	out := strings.TrimLeft(string(b), ".")
	if out == "" {
		out = "key"
	}
	return out
}

// writePubFiles writes one OpenSSH public key file per key (0644).
func writePubFiles(e *env, phones []store.Phone, dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	used := map[string]bool{}
	n := 0
	for _, ph := range phones {
		for _, k := range ph.Keys {
			if _, err := sshwire.ValidateKeyBlob(k.Blob); err != nil {
				continue
			}
			base := pubFileName(k.Name)
			name := base + ".pub"
			for i := 2; used[name]; i++ {
				name = fmt.Sprintf("%s-%d.pub", base, i)
			}
			used[name] = true
			path := filepath.Join(dir, name)
			line := authorizedKey(k.Blob, fmt.Sprintf("%s (silo: %s)", k.Name, ph.Name)) + "\n"
			if err := os.WriteFile(path, []byte(line), 0o644); err != nil {
				return err
			}
			_ = os.Chmod(path, 0o644) // WriteFile keeps an existing file's mode
			e.printf("%s  %s\n", path, k.Name)
			n++
		}
	}
	if n == 0 {
		return errors.New("no paired phones with keys; run `silo-agent pair`")
	}
	e.printf("\nPin a key for a host in ~/.ssh/config, e.g.:\n\n  Host github.com\n    IdentitiesOnly yes\n    IdentityFile %s\n",
		filepath.Join(dir, pubFileName(phones[0].Keys[0].Name)+".pub"))
	return nil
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
	// The setup hints use the named key, else the best-ranked key: a Secure
	// Enclave P-256 key, then a software key (stock OpenSSH accepts those),
	// then anything else (ML-DSA keys do not work with stock OpenSSH / GitHub).
	var hint []byte
	bestRank := 99
	n := 0
	for _, ph := range phones {
		for _, k := range ph.Keys {
			alg, err := sshwire.ValidateKeyBlob(k.Blob)
			if err != nil {
				continue
			}
			n++
			p("# %s on %s [%s] (%s, %s)\n", k.Name, ph.Name, msg.Fingerprint(ph.Sig), keyLabel(k.Policy, k.Timed, k.Storage), sshwire.Fingerprint(k.Blob))
			if alg == sshwire.MLDSA87Algorithm {
				p("# warning: %s\n", sshwire.MLDSA87Warning)
			}
			p("%s\n\n", authorizedKey(k.Blob, k.Name))
			if only != "" {
				if hint == nil && only == k.Name {
					hint = k.Blob
				}
				continue
			}
			rank := 2
			switch {
			case alg == sshwire.KeyAlgorithm && !k.Software():
				rank = 0
			case k.Software():
				rank = 1
			}
			if rank < bestRank {
				hint, bestRank = k.Blob, rank
			}
		}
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
		p("\n  or let silo-agent add IdentityAgent to ~/.ssh/config (ssh and git over SSH;\n")
		p("  commit signing still needs SSH_AUTH_SOCK):\n\n    silo-agent ssh-config install [--host github.com]\n")
	}
	return nil
}
