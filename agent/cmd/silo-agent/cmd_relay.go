package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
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

const relayUsage = `usage: silo-agent relay set <URL [URL...] | off> [--force] [--no-restart]
       silo-agent relay add <URL> [--force] [--no-restart]
       silo-agent relay remove <URL> [--no-restart]

The first relay is the primary (the one in the pairing QR code); up to two
backups follow it. Phones are told without re-pairing.`

// parseRelayArg turns "off" into "" and validates a relay URL.
func parseRelayArg(s string) (string, error) {
	if s == "off" {
		return "", nil
	}
	if !config.ValidRelayURL(s) {
		return "", usageError{fmt.Sprintf("invalid relay URL %q (https://… or off)", s)}
	}
	return strings.TrimRight(s, "/"), nil
}

func sameRelay(a, b string) bool { return config.SameRelay(a, b) }

// relayHTTP is the HTTP client for pushes from the CLI (nil: the default;
// replaced in tests to trust test TLS relays).
var relayHTTP *http.Client

// relayClients are clients for relay URLs, in order.
func relayClients(urls []string, id *proto.Identity) []*relay.Client {
	cs := relay.Clients(urls, id, nil)
	for _, c := range cs {
		c.HTTP = relayHTTP
	}
	return cs
}

// relayArgs parses flags anywhere among the positional arguments.
func relayArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := parse(fs, args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			return pos, nil
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

// cmdRelay changes this desktop's relays, and tells the phones paired with
// it without re-pairing (PROTOCOL.md §4.6, §6.8).
func cmdRelay(e *env, args []string) error {
	if len(args) == 0 {
		return usageError{relayUsage}
	}
	sub := args[0]
	if sub != "set" && sub != "add" && sub != "remove" {
		return usageError{relayUsage}
	}
	fs := newFlags(e, "relay "+sub)
	force := new(bool)
	if sub != "remove" {
		force = fs.Bool("force", false, "switch even if a new relay does not answer now")
	}
	noRestart := fs.Bool("no-restart", false, "do not restart the agent service")
	pos, err := relayArgs(fs, args[1:])
	if err != nil {
		return err
	}
	if len(pos) == 0 || (sub != "set" && len(pos) != 1) {
		return usageError{relayUsage}
	}
	var urls []string
	for _, a := range pos {
		if a == "off" && (sub != "set" || len(pos) != 1) {
			return usageError{relayUsage}
		}
		u, err := parseRelayArg(a)
		if err != nil {
			return err
		}
		if u != "" {
			urls = append(urls, u)
		}
	}
	cfg, id, err := e.load(false)
	if err != nil {
		return err
	}
	from := cfg.Relays()
	var to []string
	switch sub {
	case "set":
		to = urls
	case "add":
		if slices.ContainsFunc(from, func(r string) bool { return sameRelay(r, urls[0]) }) {
			e.printf("%s is already one of this desktop's relays\n", urls[0])
			return nil
		}
		to = append(slices.Clone(from), urls[0])
	case "remove":
		i := slices.IndexFunc(from, func(r string) bool { return sameRelay(r, urls[0]) })
		if i < 0 {
			return fmt.Errorf("%s is not one of this desktop's relays (%s)", urls[0], relaysLabel(from))
		}
		to = slices.Delete(slices.Clone(from), i, i+1)
	}
	if err := config.ValidateRelays(to); err != nil {
		return usageError{err.Error()}
	}
	if config.SameRelays(from, to) {
		e.printf("This desktop already uses %s\n", relaysLabel(to))
		return nil
	}
	for _, u := range to {
		if slices.ContainsFunc(from, func(r string) bool { return sameRelay(r, u) }) {
			continue // already in use: nothing new to check
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		info, err := relayInfoFunc(ctx, u)
		cancel()
		switch {
		case err != nil && !*force:
			return fmt.Errorf("%s does not answer (%v); check the URL, or pass --force to switch anyway", u, err)
		case err != nil:
			e.printf("warning: %s does not answer now (%v); phones register there once it does\n", u, err)
		default:
			e.printf("New relay: %s (%s)\n", u, describeRelay(info))
			if info.Mode == relayapi.ModePrivate {
				e.printf("This relay is private: its operator must allowlist this desktop: DESKTOPS %s\n", allowlistEntry(id))
			}
			if info.Push == relayapi.PushNone {
				e.printf("warning: this relay sends no notifications, so phones are not woken through it\n")
			}
		}
	}
	st, err := store.Open(e.paths().Phones())
	if err != nil {
		return err
	}
	cfg.SetRelays(to)
	if err := config.Save(e.dir, cfg); err != nil {
		return err
	}
	if len(from) <= 1 && len(to) <= 1 {
		e.printf("Relay: %s -> %s\n", relayLabel(first(from)), relayLabel(first(to)))
	} else {
		e.printf("Relays: %s -> %s\n", relaysLabel(from), relaysLabel(to))
	}

	phones := st.Phones()
	if len(phones) > 0 {
		reply := msg.Reply{Endpoints: replyEndpoints(e, cfg), Relay: len(to) > 0}
		moves := &relaymove.Store{Path: e.paths().RelayMoves()}
		push := func(ctx context.Context, via []string, p store.Phone, env *proto.Envelope) error {
			_, err := relay.PushAny(ctx, relayClients(via, id), p.ID, *p.Grant, env)
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		res, err := relaymove.Start(ctx, id, phones, moves, from, to, reply, push, time.Now())
		cancel()
		if err != nil {
			return err
		}
		e.printf("\nPaired phones:\n")
		for _, r := range res {
			switch r.Outcome {
			case relaymove.Pushed:
				e.printf("  %s: told through the old relays. Open Silo on it to finish: it registers at the new relays and confirms.\n", r.Phone.Name)
			case relaymove.Done:
				e.printf("  %s: told\n", r.Phone.Name)
			case relaymove.Unchanged:
				if r.Phone.Supports(msg.FeatureRelays) {
					e.printf("  %s: already told; waiting for it to confirm (open Silo on it)\n", r.Phone.Name)
				} else {
					e.printf("  %s: nothing to tell; its Silo version uses the primary relay only (update the app, or open Silo on the phone and tap Sync keys)\n", r.Phone.Name)
				}
			case relaymove.Pending:
				e.printf("  %s: the old relays can't take the message now (%v); the agent keeps trying for 7 days\n", r.Phone.Name, r.Err)
			default:
				why := "it has no push grant"
				if r.Err != nil {
					why = "the old relays no longer reach it"
				} else if r.Phone.Grant != nil {
					why = "there was no relay to reach it through"
				}
				e.printf("  %s: can't be told (%s); pair it again: silo-agent unpair %q && silo-agent pair\n", r.Phone.Name, why, r.Phone.Name)
			}
		}
	}
	if len(to) == 0 {
		e.printf("\nWithout a relay, phones are not woken: requests reach a phone over Tailscale only while Silo is open on it.\n")
	}
	if *noRestart {
		e.printf("\nRestart the agent so it uses the new relays: silo-agent service restart\n")
		return nil
	}
	restartAgent(e, cfg)
	return nil
}

func first(l []string) string {
	if len(l) == 0 {
		return ""
	}
	return l[0]
}

// relaysLabel is "A (primary), B (backup)" or "no relay".
func relaysLabel(l []string) string {
	if len(l) == 0 {
		return "no relay"
	}
	if len(l) == 1 {
		return l[0]
	}
	parts := []string{l[0] + " (primary)"}
	for _, r := range l[1:] {
		parts = append(parts, r+" (backup)")
	}
	return strings.Join(parts, ", ")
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
