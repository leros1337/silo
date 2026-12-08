package main

import (
	"context"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/leros1337/silo/agent/internal/config"
	"github.com/leros1337/silo/agent/internal/daemon"
	"github.com/leros1337/silo/agent/internal/listener"
	"github.com/leros1337/silo/agent/internal/relay"
	"github.com/leros1337/silo/agent/internal/relaymove"
	"github.com/leros1337/silo/agent/internal/service"
	"github.com/leros1337/silo/agent/internal/store"
	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/proto"
	"github.com/leros1337/silo/proto/go/relayapi"
)

const relayUsage = "usage: silo-agent relay set <https://relay.example.com | off> [--force] [--no-restart]"

// parseRelayArg turns "off" into "" and validates a relay URL.
func parseRelayArg(s string) (string, error) {
	if s == "off" {
		return "", nil
	}
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return "", usageError{fmt.Sprintf("invalid relay URL %q (https://… or off)", s)}
	}
	return strings.TrimRight(s, "/"), nil
}

func sameRelay(a, b string) bool { return strings.TrimRight(a, "/") == strings.TrimRight(b, "/") }

// cmdRelay moves this desktop, and the phones paired with it, to another
// relay without re-pairing (PROTOCOL.md §4.6).
func cmdRelay(e *env, args []string) error {
	if len(args) == 0 || args[0] != "set" {
		return usageError{relayUsage}
	}
	fs := newFlags(e, "relay set")
	force := fs.Bool("force", false, "switch even if the new relay does not answer now")
	noRestart := fs.Bool("no-restart", false, "do not restart the agent service")
	if err := parse(fs, args[1:]); err != nil {
		return err
	}
	rest := fs.Args()
	if len(rest) == 0 {
		return usageError{relayUsage}
	}
	if err := parse(fs, rest[1:]); err != nil { // flags after the URL
		return err
	}
	if fs.NArg() != 0 {
		return usageError{relayUsage}
	}
	to, err := parseRelayArg(rest[0])
	if err != nil {
		return err
	}
	cfg, id, err := e.load(false)
	if err != nil {
		return err
	}
	from := cfg.RelayURL
	if sameRelay(from, to) {
		e.printf("This desktop already uses %s\n", relayLabel(to))
		return nil
	}
	if to != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		info, err := relayInfoFunc(ctx, to)
		cancel()
		switch {
		case err != nil && !*force:
			return fmt.Errorf("%s does not answer (%v); check the URL, or pass --force to switch anyway", to, err)
		case err != nil:
			e.printf("warning: %s does not answer now (%v); phones register there once it does\n", to, err)
		default:
			e.printf("New relay: %s (%s)\n", to, describeRelay(info))
			if info.Mode == relayapi.ModePrivate {
				e.printf("This relay is private: its operator must allowlist this desktop: DESKTOPS %s\n", allowlistEntry(id))
			}
			if info.Push == relayapi.PushNone {
				e.printf("warning: this relay sends no notifications, so phones are not woken for requests\n")
			}
		}
	}
	st, err := store.Open(e.paths().Phones())
	if err != nil {
		return err
	}
	cfg.RelayURL = to
	if err := config.Save(e.dir, cfg); err != nil {
		return err
	}
	e.printf("Relay: %s -> %s\n", relayLabel(from), relayLabel(to))

	phones := st.Phones()
	if len(phones) > 0 {
		reply := msg.Reply{Endpoints: replyEndpoints(e, cfg), Relay: to != ""}
		moves := &relaymove.Store{Path: e.paths().RelayMoves()}
		push := func(ctx context.Context, via string, p store.Phone, env *proto.Envelope) error {
			_, err := (&relay.Client{BaseURL: via, Identity: id}).Push(ctx, p.ID, *p.Grant, env)
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		res, err := relaymove.Start(ctx, id, phones, moves, from, to, reply, push, time.Now())
		cancel()
		if err != nil {
			return err
		}
		e.printf("\nPaired phones:\n")
		for _, r := range res {
			switch r.Outcome {
			case relaymove.Pushed:
				e.printf("  %s: told through the old relay. Open Silo on it to finish: it registers at the new relay and confirms.\n", r.Phone.Name)
			case relaymove.Done:
				e.printf("  %s: told\n", r.Phone.Name)
			case relaymove.Pending:
				e.printf("  %s: the old relay can't take the message now (%v); the agent keeps trying for 7 days\n", r.Phone.Name, r.Err)
			default:
				why := "it has no push grant"
				if r.Err != nil {
					why = "the old relay no longer reaches it"
				} else if r.Phone.Grant != nil {
					why = "there was no relay to reach it through"
				}
				e.printf("  %s: can't be told (%s); pair it again: silo-agent unpair %q && silo-agent pair\n", r.Phone.Name, why, r.Phone.Name)
			}
		}
	}
	if to == "" {
		e.printf("\nWithout a relay, phones are not woken: requests reach a phone over Tailscale only while Silo is open on it.\n")
	}
	if *noRestart {
		e.printf("\nRestart the agent so it uses the new relay: silo-agent service restart\n")
		return nil
	}
	restartAgent(e, cfg)
	return nil
}

func relayLabel(u string) string {
	if u == "" {
		return "no relay"
	}
	return u
}

// replyEndpoints are where phones can answer directly: the running daemon's
// live endpoints, else what it would listen on.
func replyEndpoints(e *env, cfg config.Config) []string {
	if s, err := daemon.ReadState(e.paths().State()); err == nil && len(s.Endpoints) > 0 {
		return s.Endpoints
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if in, err := daemon.ResolveInbox(ctx, cfg, daemon.DefaultDiscover); err == nil {
		return in.Endpoints
	}
	return []string{}
}

// restartAgent makes a running agent pick up the new relay: through the
// service manager when auto-start is installed, else it asks the user
// (replaced in tests).
var restartAgent = func(e *env, cfg config.Config) {
	exe, err := service.ResolveExecutable()
	if err == nil {
		spec := service.Spec{Exe: exe, Socket: cfg.SocketPath, Pipe: cfg.PipeName}
		if def, derr := config.DefaultDir(); derr != nil || filepath.Clean(def) != filepath.Clean(e.dir) {
			spec.Home = e.dir
		}
		if mgr, merr := serviceManager(spec); merr == nil && mgr.Installed() {
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			if err := mgr.Restart(ctx, e.stdout); err == nil {
				return
			}
		}
	}
	if c, err := listener.Dial(cfg.AgentAddress(), time.Second); err == nil {
		_ = c.Close()
		fmt.Fprintf(e.stdout, "\nRestart the running agent so it connects to the new relay (stop `silo-agent start` and start it again).\n")
		return
	}
	fmt.Fprintf(e.stdout, "\nStart the agent (`silo-agent service install` or `silo-agent start`); it delivers what is still pending.\n")
}
