package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/leros1337/silo/agent/internal/config"
	"github.com/leros1337/silo/agent/internal/daemon"
	"github.com/leros1337/silo/agent/internal/identity"
	"github.com/leros1337/silo/agent/internal/logfile"
	"github.com/leros1337/silo/agent/internal/relay"
	"github.com/leros1337/silo/agent/internal/service"
	"github.com/leros1337/silo/agent/internal/store"
	"github.com/leros1337/silo/proto/go/proto"
	"github.com/leros1337/silo/proto/go/relayapi"
)

func cmdInit(e *env, args []string) error {
	fs := newFlags(e, "init")
	relayURL := fs.String("relay", "", "relay Worker base URL, or \"off\" for none (default "+config.DefaultRelayURL+" on first init)")
	listen := fs.String("listen", "", "inbox listen IP (default: this machine's Tailscale addresses)")
	name := fs.String("name", "", "desktop name shown on the phone (default: hostname)")
	port := fs.Int("port", 0, "inbox port (default 7465)")
	socket := fs.String("socket", "", "unix agent socket path (default ~/.silo/agent.sock)")
	pipe := fs.String("pipe", "", `Windows pipe name (default \\.\pipe\silo-ssh-agent)`)
	timeout := fs.Duration("timeout", 0, "sign request timeout (default 60s)")
	store := fs.String("identity-store", "", "where the private keys live: auto | keychain | dpapi | file (default auto)")
	if err := parse(fs, args); err != nil {
		return err
	}
	_, statErr := os.Stat(e.paths().Config())
	fresh := os.IsNotExist(statErr)
	cfg, err := config.Load(e.dir)
	if err != nil {
		return err
	}
	e.warnRelays(cfg)
	prevRelay := cfg.RelayURL
	switch {
	case *relayURL == "off":
		if len(cfg.BackupRelays) > 0 {
			e.printf("Also dropping the backup relays: %s\n", strings.Join(cfg.BackupRelays, ", "))
		}
		cfg.SetRelays(nil)
	case *relayURL == "" && fresh:
		cfg.RelayURL = config.DefaultRelayURL
	case *relayURL != "":
		if !config.ValidRelayURL(*relayURL) {
			return usageError{fmt.Sprintf("invalid --relay URL %q", *relayURL)}
		}
		// --relay sets the primary (§6.8); a backup equal to it is dropped.
		cfg.RelayURL = *relayURL
		cfg.BackupRelays = slices.DeleteFunc(cfg.BackupRelays, func(b string) bool { return config.SameRelay(b, *relayURL) })
		if len(cfg.BackupRelays) == 0 {
			cfg.BackupRelays = nil
		}
	}
	if err := config.ValidateRelays(cfg.Relays()); err != nil {
		return usageError{fmt.Sprintf("--relay: %v", err)}
	}
	set := func(dst *string, v string) {
		if v != "" {
			*dst = v
		}
	}
	set(&cfg.ListenAddr, *listen)
	set(&cfg.Name, *name)
	set(&cfg.SocketPath, *socket)
	set(&cfg.PipeName, *pipe)
	set(&cfg.IdentityStore, *store)
	if *port != 0 {
		cfg.Port = *port
	}
	if *timeout > 0 {
		cfg.RequestTimeout = config.Duration(*timeout)
	}
	if _, err := e.backend(cfg); err != nil { // validate before writing anything
		return err
	}
	if err := config.Save(e.dir, cfg); err != nil {
		return err
	}
	id, backend, st, err := e.loadIdentity(cfg, true, e.cliLogger())
	if err != nil {
		return err
	}
	switch st {
	case identity.Created:
		e.printf("Created a new desktop identity.\n")
	case identity.Migrated:
		e.printf("Moved the desktop identity out of the plaintext identity.json.\n")
	default:
		e.printf("Using the existing desktop identity.\n")
	}
	e.printf("  desktop:  %s\n  id:       %s\n  identity: %s (%s)\n  config:   %s\n",
		cfg.Name, id.ID(), backend.Name(), backend.Location(), e.paths().Config())
	if cfg.RelayURL == "" {
		e.printf("  relay:    not configured (set with `silo-agent init --relay https://…`)\n\n")
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		info, err := relayInfoFunc(ctx, cfg.RelayURL)
		cancel()
		switch {
		case err != nil:
			e.printf("  relay:    %s (unreachable: %v)\n", cfg.RelayURL, err)
			e.printf("\nIf this relay is private, its operator must allowlist this desktop\n"+
				"(Worker DESKTOPS secret / relayd allowed_desktops); public relays need nothing:\n\n  DESKTOPS: %s\n\n", allowlistEntry(id))
		case info.Mode == relayapi.ModePrivate:
			e.printf("  relay:    %s (%s)\n", cfg.RelayURL, describeRelay(info))
			e.printf("\nThis relay is private: ask its operator to add this desktop to the allowlist\n"+
				"(Worker DESKTOPS secret / relayd allowed_desktops):\n\n  DESKTOPS: %s\n\n", allowlistEntry(id))
		default:
			e.printf("  relay:    %s (%s)\n\n", cfg.RelayURL, describeRelay(info))
		}
		if err == nil && info.Push == relayapi.PushNone {
			e.printf("warning: this relay sends no notifications, so phones are not woken for requests.\n\n")
		}
	}
	if !fresh && !sameRelay(prevRelay, cfg.RelayURL) {
		warnPhonesLeftBehind(e, prevRelay, cfg.RelayURL)
	}
	e.printf("Next: `silo-agent service install` (or keep `silo-agent start` running), then `silo-agent pair`.\n")
	return nil
}

// warnPhonesLeftBehind: `init --relay` changes only this desktop. Phones
// stay registered at the old relay and cannot be woken through the new one
// until they are told (`relay set`) or paired again.
func warnPhonesLeftBehind(e *env, from, to string) {
	st, err := store.Open(e.paths().Phones())
	if err != nil || len(st.Phones()) == 0 {
		return
	}
	var names []string
	for _, p := range st.Phones() {
		names = append(names, fmt.Sprintf("%q", p.Name))
	}
	e.printf("warning: the relay changed from %s to %s, but %d paired phone(s) were not told: %s.\n"+
		"         They can't be woken through the new relay. Undo this with `silo-agent init --relay %s`\n"+
		"         and use `silo-agent relay set %s` instead (it moves the phones), or pair them again.\n\n",
		relayLabel(from), relayLabel(to), len(names), strings.Join(names, ", "), relayArg(from), relayArg(to))
}

func relayArg(u string) string {
	if u == "" {
		return "off"
	}
	return u
}

// allowlistEntry is this desktop's entry for a private relay's allowlist
// (a JSON array of desktop ids, PROTOCOL.md §6.4).
func allowlistEntry(id *proto.Identity) string {
	return fmt.Sprintf(`["%s"]`, id.ID())
}

// relayInfoFunc fetches GET /v1/info (replaced in tests).
var relayInfoFunc = func(ctx context.Context, url string) (relayapi.Info, error) {
	return (&relay.Client{BaseURL: url}).Info(ctx)
}

// describeRelay summarises /v1/info for humans.
func describeRelay(info relayapi.Info) string {
	s := fmt.Sprintf("%s, push %s", info.Mode, info.Push)
	if info.Push == relayapi.PushUpstream && info.Upstream != "" {
		s += " via " + info.Upstream
	}
	if len(info.APNsTopics) > 0 {
		s += ", topics " + strings.Join(info.APNsTopics, ",")
	}
	if info.Impl != "" {
		s += ", " + info.Impl + " " + info.Version
	}
	return s
}

// cmdStart runs the agent daemon in the foreground. `run` is its old name,
// kept because auto-start entries written by 0.1 and 0.2 still call it.
func cmdStart(e *env, args []string) error {
	fs := newFlags(e, "start")
	level := fs.String("log-level", "", "debug | info | warn | error (default: config log_level or info)")
	format := fs.String("log-format", "text", "text | json")
	logPath := fs.String("log-file", "", "write logs to this file (rotated at 5 MiB, one .1 backup) instead of stderr")
	setenv := fs.Bool("launchd-setenv", false, "macOS: export SSH_AUTH_SOCK to GUI apps via launchctl setenv while running")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *setenv && runtime.GOOS != "darwin" {
		return usageError{"--launchd-setenv is only supported on macOS"}
	}
	cfg, err := config.Load(e.dir)
	if err != nil {
		return err
	}
	if *level == "" {
		*level = cfg.LogLevel
	}
	var w io.Writer = e.stderr
	if *logPath != "" {
		lf, err := logfile.Open(*logPath, logfile.DefaultMaxSize)
		if err != nil {
			return fmt.Errorf("log file: %w", err)
		}
		defer lf.Close()
		w = lf
	}
	log := newLogger(w, *level, *format)
	log.Info("silo-agent starting", "version", version, "desktop", cfg.Name, "pid", os.Getpid())
	cleanupOldBinariesInBackground() // Windows: binaries an update renamed to *.old
	id, backend, _, err := e.loadIdentity(cfg, false, log)
	if err != nil {
		log.Error("cannot load identity", "err", err)
		return err
	}
	log.Info("identity loaded", "id", id.ID(), "store", backend.Name(), "timeout", time.Duration(cfg.RequestTimeout).String())
	d, err := daemon.New(daemon.Options{Dir: e.dir, Config: cfg, Identity: id, Log: log})
	if err != nil {
		log.Error("cannot start", "err", err)
		return err
	}
	log.Info("point OpenSSH at the agent", "SSH_AUTH_SOCK", cfg.AgentAddress())

	if *setenv {
		r := service.ExecRunner{}
		if err := service.LaunchdSetenv(context.Background(), r, cfg.SocketPath); err != nil {
			log.Warn("launchctl setenv failed", "err", err)
		} else {
			log.Info("exported SSH_AUTH_SOCK to launchd", "value", cfg.SocketPath)
			defer func() {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				if service.LaunchdUnsetenvIfOurs(ctx, r, cfg.SocketPath) {
					log.Info("removed SSH_AUTH_SOCK from launchd")
				}
			}()
		}
	}

	ctx, cancel := signalContext()
	defer cancel()
	err = d.Run(ctx)
	log.Info("silo-agent stopped")
	return err
}
