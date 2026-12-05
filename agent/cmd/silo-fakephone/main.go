// Command silo-fakephone is a software stand-in for the Silo iPhone app, for
// developing and testing silo-agent without a phone. It pairs from a silo://
// URL, keeps its keys in a JSON state file (plain text, dev only), and answers
// sign requests either as a local fake relay Worker (`relay`) or from stdin
// (`respond`). See agent/README.md for the dev loop.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/leros1337/silo/agent/internal/fakerelay"
	"github.com/leros1337/silo/agent/internal/fsutil"
	"github.com/leros1337/silo/agent/internal/msg"
	"github.com/leros1337/silo/agent/internal/proto"
	"github.com/leros1337/silo/agent/internal/sshwire"
	"github.com/leros1337/silo/agent/internal/testphone"
)

const usage = `usage: silo-fakephone [--state FILE] [--name NAME] <command> [flags]

commands:
  show                      print the phone id, its SSH public keys and paired desktops
  pair <silo://pair?p=...>  pair with a desktop (pair_confirm to its endpoints, then relay)
  relay [flags]             run a local fake relay Worker that answers pushes as the phone
      --listen ADDR         listen address (default 127.0.0.1:8787)
      --desktops JSON       DESKTOPS secret, e.g. the entry printed by silo-agent init
      --mode MODE           auto | ask | deny | error | ignore (default ask)
  respond [--mode MODE]     answer envelopes read from stdin, one JSON object per line
                            (bare envelope, /v1/push body, or APNs payload with "silo")
  update [--add-key NAME [--type p256|mldsa]]
                            send phone_update to every paired desktop

--state defaults to $SILO_FAKEPHONE_STATE or <user config dir>/silo-fakephone/phone.json.
The state file holds private keys in plain JSON: for development only.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	g := flag.NewFlagSet("silo-fakephone", flag.ContinueOnError)
	g.SetOutput(stderr)
	g.Usage = func() { fmt.Fprint(stderr, usage) }
	state := g.String("state", defaultState(), "state file")
	name := g.String("name", "Fake iPhone", "phone name (used when creating the state)")
	if err := g.Parse(args); err != nil || g.NArg() == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	c := &cli{state: *state, name: *name, stdin: bufio.NewReader(stdin), stdout: stdout, stderr: stderr}
	var err error
	switch cmd, rest := g.Arg(0), g.Args()[1:]; cmd {
	case "show":
		err = c.show()
	case "pair":
		err = c.pair(rest)
	case "relay":
		err = c.relay(rest)
	case "respond":
		err = c.respond(rest)
	case "update":
		err = c.update(rest)
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n%s", cmd, usage)
		return 2
	}
	if err != nil {
		fmt.Fprintln(stderr, "silo-fakephone:", err)
		return 1
	}
	return 0
}

func defaultState() string {
	if s := os.Getenv("SILO_FAKEPHONE_STATE"); s != "" {
		return s
	}
	if d, err := os.UserConfigDir(); err == nil {
		return filepath.Join(d, "silo-fakephone", "phone.json")
	}
	return "silo-fakephone.json"
}

type cli struct {
	state, name string
	stdin       *bufio.Reader
	stdout      io.Writer
	stderr      io.Writer
	mu          sync.Mutex // serializes state writes and prompts
}

func (c *cli) printf(format string, a ...any) { fmt.Fprintf(c.stdout, format, a...) }

func loadPhone(path, name string) (*testphone.Phone, bool, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		p, err := testphone.New(name)
		return p, true, err
	}
	if err != nil {
		return nil, false, err
	}
	p := &testphone.Phone{}
	if err := json.Unmarshal(raw, p); err != nil {
		return nil, false, fmt.Errorf("%s: %w", path, err)
	}
	return p, false, nil
}

func savePhone(path string, p *testphone.Phone) error {
	raw, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(path, raw, 0o600)
}

func (c *cli) load() (*testphone.Phone, error) {
	p, created, err := loadPhone(c.state, c.name)
	if err != nil {
		return nil, err
	}
	if created {
		if err := savePhone(c.state, p); err != nil {
			return nil, err
		}
		fmt.Fprintf(c.stderr, "created fake phone %s in %s\n", p.ID(), c.state)
	}
	return p, nil
}

func (c *cli) show() error {
	p, err := c.load()
	if err != nil {
		return err
	}
	c.printf("phone %q id=%s\nstate: %s\n\nkeys:\n", p.Name, p.ID(), c.state)
	for _, k := range p.KeyInfos() {
		pub, _ := ssh.ParsePublicKey(k.Blob)
		c.printf("  %s %s (%s) %s", k.Name, ssh.FingerprintSHA256(pub), k.Policy, ssh.MarshalAuthorizedKey(pub))
	}
	c.printf("\ndesktops:\n")
	for _, d := range p.Desktops() {
		c.printf("  %q id=%s endpoints=%v relay=%s\n", d.Name, d.ID, d.Endpoints, d.Relay)
	}
	return nil
}

func (c *cli) pair(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: silo-fakephone pair 'silo://pair?p=...'")
	}
	pl, err := msg.ParsePairURL(strings.TrimSpace(args[0]))
	if err != nil {
		return err
	}
	p, err := c.load()
	if err != nil {
		return err
	}
	env, err := p.PairConfirm(pl)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	via, code, err := testphone.Deliver(ctx, pl.Endpoints, pl.Relay, pl.ID, true, env)
	if err != nil {
		return fmt.Errorf("deliver pair_confirm: %w", err)
	}
	if code != http.StatusOK {
		return fmt.Errorf("desktop rejected pair_confirm via %s: HTTP %d", via, code)
	}
	if err := savePhone(c.state, p); err != nil {
		return err
	}
	c.printf("paired with %q (%s) via %s\n", pl.Name, pl.ID, via)
	return nil
}

func (c *cli) update(args []string) error {
	fl := flag.NewFlagSet("update", flag.ContinueOnError)
	fl.SetOutput(c.stderr)
	addKey := fl.String("add-key", "", "generate another SSH key with this name first")
	policy := fl.String("policy", msg.PolicyPresence, "policy for --add-key")
	keyType := fl.String("type", "p256", "key type for --add-key: p256 | mldsa (ssh-mldsa-87)")
	if err := fl.Parse(args); err != nil {
		return err
	}
	p, err := c.load()
	if err != nil {
		return err
	}
	if *addKey != "" {
		var err error
		switch *keyType {
		case "p256":
			_, err = p.AddKey(*addKey, *policy)
		case "mldsa":
			_, err = p.AddMLDSAKey(*addKey, *policy)
			fmt.Fprintln(c.stderr, "note:", sshwire.MLDSA87Warning)
		default:
			err = fmt.Errorf("unknown --type %q", *keyType)
		}
		if err != nil {
			return err
		}
		if err := savePhone(c.state, p); err != nil {
			return err
		}
	}
	for _, d := range p.Desktops() {
		env, err := p.PhoneUpdate(d.ID)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		via, code, err := testphone.Deliver(ctx, d.Endpoints, d.Relay, d.ID, true, env)
		cancel()
		if err != nil {
			fmt.Fprintf(c.stderr, "%s: %v\n", d.Name, err)
			continue
		}
		c.printf("%s: phone_update via %s -> HTTP %d\n", d.Name, via, code)
	}
	return nil
}

// decider maps a mode to the simulated user's choice.
func decider(mode string, in *bufio.Reader, out io.Writer) (func(msg.SignRequest) testphone.Decision, error) {
	switch mode {
	case "auto":
		return func(msg.SignRequest) testphone.Decision { return testphone.Approve }, nil
	case "deny":
		return func(msg.SignRequest) testphone.Decision { return testphone.Deny }, nil
	case "error":
		return func(msg.SignRequest) testphone.Decision { return testphone.Fail }, nil
	case "ignore":
		return func(msg.SignRequest) testphone.Decision { return testphone.Ignore }, nil
	case "ask":
		return func(req msg.SignRequest) testphone.Decision {
			fmt.Fprintf(out, "\n%s\nApprove? [y/N] ", describe(req))
			line, _ := in.ReadString('\n')
			if a := strings.ToLower(strings.TrimSpace(line)); a == "y" || a == "yes" {
				return testphone.Approve
			}
			return testphone.Deny
		}, nil
	}
	return nil, fmt.Errorf("unknown mode %q (auto | ask | deny | error | ignore)", mode)
}

// describe renders a request the way the phone UI would: classify the data
// first (§7), desktop-supplied context second.
func describe(req msg.SignRequest) string {
	var b strings.Builder
	cl := sshwire.Classify(req.Data)
	switch cl.Kind {
	case sshwire.KindSSHSIG:
		fmt.Fprintf(&b, "Signature request: SSHSIG namespace=%q hash=%s", cl.Namespace, cl.HashAlgorithm)
		if cl.Namespace == "git" {
			b.WriteString(" (Git commit/tag signature)")
		}
	case sshwire.KindUserAuth:
		fmt.Fprintf(&b, "Signature request: SSH login as %q", cl.User)
		if len(cl.HostKey) > 0 {
			fmt.Fprintf(&b, " host key %s", sshwire.Fingerprint(cl.HostKey))
		}
	default:
		fmt.Fprintf(&b, "WARNING: unknown data (%d bytes)", len(req.Data))
	}
	if req.Ctx != nil {
		if req.Ctx.Desktop != "" {
			fmt.Fprintf(&b, "\n  desktop: %s", req.Ctx.Desktop)
		}
		if pr := req.Ctx.Process; pr != nil {
			fmt.Fprintf(&b, "\n  process: %s (pid %d) chain %v", pr.Name, pr.PID, pr.Chain)
		}
		if sb := req.Ctx.SessionBind; sb != nil {
			fmt.Fprintf(&b, "\n  session bound to host key %s forwarded=%v", sshwire.Fingerprint(sb.HostKey), sb.Forwarded)
		}
	}
	return b.String()
}

// handle opens one sign_request and delivers the answer like the app would.
func (c *cli) handle(env *proto.Envelope, decide func(msg.SignRequest) testphone.Decision) {
	c.mu.Lock() // one prompt at a time; also orders state reads
	defer c.mu.Unlock()
	p, err := c.load()
	if err != nil {
		fmt.Fprintln(c.stderr, "load state:", err)
		return
	}
	req, d, err := p.OpenSignRequest(env)
	if err != nil {
		fmt.Fprintf(c.stderr, "rejecting envelope %s: %v\n", env.ID, err)
		return
	}
	dec := decide(req)
	resp, err := p.Answer(env, req, dec)
	if err != nil || resp == nil {
		if err != nil {
			fmt.Fprintln(c.stderr, "answer:", err)
		}
		fmt.Fprintf(c.stderr, "request %s: no answer sent\n", env.ID)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	via, code, err := testphone.Deliver(ctx, req.Reply.Endpoints, d.Relay, d.ID, req.Reply.Relay, resp)
	if err != nil {
		fmt.Fprintf(c.stderr, "request %s: deliver failed: %v\n", env.ID, err)
		return
	}
	fmt.Fprintf(c.stderr, "request %s: answered via %s -> HTTP %d\n", env.ID, via, code)
}

func (c *cli) relay(args []string) error {
	fl := flag.NewFlagSet("relay", flag.ContinueOnError)
	fl.SetOutput(c.stderr)
	listen := fl.String("listen", "127.0.0.1:8787", "listen address")
	desktops := fl.String("desktops", "", `DESKTOPS JSON, e.g. {"<id>":"<b64u sig pub>"}`)
	mode := fl.String("mode", "ask", "auto | ask | deny | error | ignore")
	if err := fl.Parse(args); err != nil {
		return err
	}
	decide, err := decider(*mode, c.stdin, c.stdout)
	if err != nil {
		return err
	}
	if _, err := c.load(); err != nil {
		return err
	}
	log := slog.New(slog.NewTextHandler(c.stderr, nil))
	fr := fakerelay.New(fakerelay.Options{Log: log, Lookup: func(id string) (*proto.Peer, bool) {
		p, _, err := loadPhone(c.state, c.name)
		if err != nil {
			return nil, false
		}
		if d := p.Desktop(id); d != nil {
			return d.Peer, true
		}
		return nil, false
	}})
	if *desktops != "" {
		var m map[string]proto.B64
		if err := json.Unmarshal([]byte(*desktops), &m); err != nil {
			return fmt.Errorf("--desktops: %w", err)
		}
		for id, sig := range m {
			// The DESKTOPS secret carries only the signing key; the relay
			// never needs the KEM key, so reuse sig as a placeholder point.
			peer, err := proto.NewPeer(sig, sig)
			if err != nil || peer.ID != id {
				return fmt.Errorf("--desktops: bad entry for %s", id)
			}
			fr.AddDesktop(peer)
		}
	}
	fr.OnPush = func(token, apnsEnv string, env *proto.Envelope) error {
		log.Info("push", "token", token, "env", apnsEnv, "kind", env.Kind, "id", env.ID)
		go c.handle(env, decide)
		return nil
	}
	fr.OnFetch = func(token, apnsEnv string, f msg.Fetch) error {
		log.Info("fetch push (large request)", "token", token, "env", apnsEnv, "id", f.ID, "endpoints", f.Endpoints, "relay", f.Relay)
		go func() {
			p, err := c.load()
			if err != nil {
				fmt.Fprintln(c.stderr, "load state:", err)
				return
			}
			d := p.Desktop(f.From)
			if d == nil {
				fmt.Fprintf(c.stderr, "fetch from unknown desktop %s\n", f.From)
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			env, via, err := testphone.FetchEnvelope(ctx, f, d.Relay)
			if err != nil {
				fmt.Fprintf(c.stderr, "fetch %s failed: %v\n", f.ID, err)
				return
			}
			fmt.Fprintf(c.stderr, "fetched %s from %s\n", f.ID, via)
			c.handle(env, decide)
		}()
		return nil
	}
	srv := &http.Server{Addr: *listen, Handler: fr, ReadHeaderTimeout: 5 * time.Second}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	go func() {
		<-ctx.Done()
		sctx, scancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer scancel()
		_ = srv.Shutdown(sctx)
	}()
	log.Info("fake relay listening", "url", "http://"+*listen, "mode", *mode, "state", c.state)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func (c *cli) respond(args []string) error {
	fl := flag.NewFlagSet("respond", flag.ContinueOnError)
	fl.SetOutput(c.stderr)
	mode := fl.String("mode", "ask", "auto | ask | deny | error | ignore")
	if err := fl.Parse(args); err != nil {
		return err
	}
	// Envelopes and y/n answers share stdin, so "ask" reads the next line
	// after each envelope.
	decide, err := decider(*mode, c.stdin, c.stdout)
	if err != nil {
		return err
	}
	for {
		line, err := c.stdin.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			env, perr := parseEnvelopeLine(line)
			if perr != nil {
				fmt.Fprintln(c.stderr, "skipping line:", perr)
			} else {
				c.handle(env, decide)
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// parseEnvelopeLine accepts a bare envelope, a /v1/push body or an APNs payload.
func parseEnvelopeLine(line []byte) (*proto.Envelope, error) {
	var probe struct {
		Envelope *proto.Envelope `json:"envelope"`
		Silo     *proto.Envelope `json:"silo"`
		Kind     string          `json:"kind"`
	}
	if err := json.Unmarshal(line, &probe); err != nil {
		return nil, err
	}
	switch {
	case probe.Envelope != nil:
		return probe.Envelope, nil
	case probe.Silo != nil:
		return probe.Silo, nil
	case probe.Kind != "":
		var env proto.Envelope
		err := json.Unmarshal(line, &env)
		return &env, err
	}
	return nil, errors.New("no envelope in line")
}
