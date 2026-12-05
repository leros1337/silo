// Package daemon wires the agent together: local agent listener, inbox HTTP
// server(s), relay WebSocket, broker and store. `silo-agent run` and the
// end-to-end tests both use it.
package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/leros1337/silo/agent/internal/broker"
	"github.com/leros1337/silo/agent/internal/config"
	"github.com/leros1337/silo/agent/internal/inbox"
	"github.com/leros1337/silo/agent/internal/listener"
	"github.com/leros1337/silo/agent/internal/msg"
	"github.com/leros1337/silo/agent/internal/pairing"
	"github.com/leros1337/silo/agent/internal/proto"
	"github.com/leros1337/silo/agent/internal/ratelimit"
	"github.com/leros1337/silo/agent/internal/relay"
	"github.com/leros1337/silo/agent/internal/replay"
	"github.com/leros1337/silo/agent/internal/sshagent"
	"github.com/leros1337/silo/agent/internal/store"
	"github.com/leros1337/silo/agent/internal/tailnet"
)

// ErrNoRelay is returned when a phone must be woken but no relay is configured.
var ErrNoRelay = errors.New("silo: no relay_url configured, cannot wake the phone")

// Discoverer finds Tailscale addresses.
type Discoverer func(ctx context.Context) (tailnet.Info, error)

// DefaultDiscover uses the tailscale CLI with an interface-scan fallback.
func DefaultDiscover(ctx context.Context) (tailnet.Info, error) {
	return tailnet.Discover(ctx, tailnet.ExecRunner, tailnet.InterfaceAddrs)
}

// Inbox is where the inbox listens and what it advertises to phones.
type Inbox struct {
	Listen    []string // host:port
	Endpoints []string // reply endpoints (http://...)
}

// ResolveInbox applies config.listen_addr / endpoints, falling back to
// Tailscale discovery.
func ResolveInbox(ctx context.Context, cfg config.Config, discover Discoverer) (Inbox, error) {
	port := fmt.Sprint(cfg.Port)
	if cfg.ListenAddr != "" {
		in := Inbox{Listen: []string{net.JoinHostPort(cfg.ListenAddr, port)}, Endpoints: cfg.Endpoints}
		if len(in.Endpoints) == 0 {
			ip, err := netip.ParseAddr(cfg.ListenAddr)
			if err == nil && ip.IsUnspecified() {
				if discover == nil {
					return Inbox{}, errors.New("silo: listen_addr is a wildcard; set endpoints")
				}
				info, err := discover(ctx)
				if err != nil {
					return Inbox{}, fmt.Errorf("silo: listen_addr is a wildcard and %w", err)
				}
				in.Endpoints = tailnet.Endpoints(info, cfg.Port)
			} else {
				in.Endpoints = []string{"http://" + in.Listen[0]}
			}
		}
		return in, nil
	}
	if discover == nil {
		return Inbox{}, tailnet.ErrNoTailnet
	}
	info, err := discover(ctx)
	if err != nil {
		return Inbox{}, err
	}
	in := Inbox{Endpoints: cfg.Endpoints}
	for _, ip := range info.IPs {
		in.Listen = append(in.Listen, net.JoinHostPort(ip.String(), port))
	}
	if len(in.Endpoints) == 0 {
		in.Endpoints = tailnet.Endpoints(info, cfg.Port)
	}
	return in, nil
}

// Options configures a Daemon. Zero-valued hooks get production defaults.
type Options struct {
	Dir      string
	Config   config.Config
	Identity *proto.Identity
	Log      *slog.Logger

	AgentListener  net.Listener   // default: listener.Listen(cfg.AgentAddress())
	InboxListeners []net.Listener // static inbox listeners (tests); disables discovery
	Pusher         broker.Pusher  // default: relay client
	Discover       Discoverer     // default: DefaultDiscover
	Now            func() time.Time

	// Listen binds inbox addresses in auto mode (default net.Listen).
	Listen func(network, addr string) (net.Listener, error)
	// Tick drives Tailscale re-discovery (default: every WatchInterval).
	Tick <-chan time.Time
	// WatchInterval is the re-discovery period (default 30s).
	WatchInterval time.Duration
}

const (
	defaultWatchInterval = 30 * time.Second
	// minRecheckGap rate-limits extra re-discovery after push failures /
	// relay reconnects.
	minRecheckGap = 5 * time.Second
	// relayEnvelopeRate limits envelopes accepted from the relay WebSocket.
	relayEnvelopeRate  = 20
	relayEnvelopeBurst = 20
	relayDropLogEvery  = 10 * time.Second
)

// Daemon is a running agent.
type Daemon struct {
	cfg      config.Config
	id       *proto.Identity
	log      *slog.Logger
	paths    config.Paths
	store    *store.Store
	broker   *broker.Broker
	inbox    *inbox.Handler
	agent    *sshagent.Server
	relay    *relay.Client
	agentL   net.Listener
	inboxes  *inboxSet
	dynamic  bool
	discover Discoverer
	tick     <-chan time.Time
	interval time.Duration
	kick     chan struct{}
	errc     chan error

	stateMu  sync.Mutex
	running  bool
	lastScan time.Time

	relayMu      sync.Mutex
	relayNow     func() time.Time
	relayBucket  *ratelimit.Bucket
	relayDropped int
	relayDropLog time.Time
}

// New opens listeners and state. Call Run to serve, or Close to release.
func New(o Options) (*Daemon, error) {
	if o.Identity == nil {
		return nil, errors.New("daemon: identity required")
	}
	log := o.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	now := o.Now
	if now == nil {
		now = time.Now
	}
	paths := config.Paths{Dir: o.Dir}
	st, err := store.Open(paths.Phones())
	if err != nil {
		return nil, err
	}
	d := &Daemon{cfg: o.Config, id: o.Identity, log: log, paths: paths, store: st, discover: o.Discover,
		tick: o.Tick, interval: o.WatchInterval, kick: make(chan struct{}, 1), errc: make(chan error, 4),
		relayBucket: ratelimit.NewBucket(relayEnvelopeRate, relayEnvelopeBurst, time.Now())}
	if d.discover == nil {
		d.discover = DefaultDiscover
	}
	if d.interval <= 0 {
		d.interval = defaultWatchInterval
	}

	if o.Config.RelayURL != "" {
		d.relay = &relay.Client{BaseURL: o.Config.RelayURL, Identity: o.Identity, Now: now,
			Log: log.With("component", "relay"), OnConnect: d.recheck}
	}
	pusher := o.Pusher
	if pusher == nil {
		pusher = broker.PusherFunc(d.relayPush)
	}
	recheckingPusher := broker.PusherFunc(func(ctx context.Context, p store.Phone, env *proto.Envelope) error {
		err := pusher.Push(ctx, p, env)
		if err != nil {
			d.recheck() // maybe the network changed under us
		}
		return err
	})

	d.broker = broker.New(broker.Config{
		Identity: o.Identity, Phones: st, Pusher: recheckingPusher, Timeout: o.Config.RequestTimeout.D(), Now: now,
		Reply: func() msg.Reply { return msg.Reply{Endpoints: d.inboxes.Endpoints(), Relay: d.relay != nil} },
		Log:   log.With("component", "broker"), MaxPending: o.Config.MaxPendingRequests,
		KeyRatePerMinute: o.Config.SignRequestsPerMinute,
	})
	d.inbox = &inbox.Handler{
		Identity: o.Identity, Store: st, Replay: replay.New(replay.DefaultTTL, now), Broker: d.broker,
		Pairing: &pairing.Verifier{Path: paths.Pairing()}, Now: now, Log: log.With("component", "inbox"),
		Limiter: ratelimit.NewLimiter(ratelimit.Config{}), MaxInFlight: inboxMaxInFlight,
		Outbox: d.broker.Outbox,
	}
	d.agent = &sshagent.Server{Keys: st, Signer: d.broker, Desktop: o.Config.Name, Log: log.With("component", "agent")}

	listen := o.Listen
	if listen == nil {
		listen = net.Listen
	}
	d.inboxes = &inboxSet{handler: d.inbox, listen: listen, port: o.Config.Port, override: o.Config.Endpoints,
		log: log.With("component", "inbox"), onChange: d.endpointsChanged,
		fatal: func(err error) {
			select {
			case d.errc <- fmt.Errorf("inbox: %w", err):
			default:
			}
		}}
	d.inboxes.init()

	ok := false
	defer func() {
		if !ok {
			d.Close()
		}
	}()

	// The agent endpoint first: a second instance must fail with
	// "already running", not with an inbox port conflict.
	d.agentL = o.AgentListener
	if d.agentL == nil {
		if d.agentL, err = listener.Listen(o.Config.AgentAddress()); err != nil {
			return nil, err
		}
	}

	switch {
	case o.InboxListeners != nil:
		eps := o.Config.Endpoints
		if len(eps) == 0 {
			for _, l := range o.InboxListeners {
				eps = append(eps, "http://"+l.Addr().String())
			}
		}
		d.inboxes.addStatic(o.InboxListeners, eps)
	case o.Config.ListenAddr != "":
		// Explicit address: fail fast, as before.
		in, err := ResolveInbox(context.Background(), o.Config, d.discover)
		if err != nil {
			return nil, err
		}
		var ls []net.Listener
		for _, addr := range in.Listen {
			l, err := listen("tcp", addr)
			if err != nil {
				for _, l := range ls {
					_ = l.Close()
				}
				return nil, fmt.Errorf("silo: inbox listen %s: %w", addr, err)
			}
			ls = append(ls, l)
		}
		d.inboxes.addStatic(ls, in.Endpoints)
	default:
		// Auto: follow Tailscale. Starting without it is fine; the watcher
		// binds the inbox when addresses appear.
		d.dynamic = true
		d.Refresh(context.Background())
		if len(d.inboxes.Endpoints()) == 0 {
			if d.relay == nil {
				log.Warn("no Tailscale address and no relay yet; sign requests fail until one is available")
			} else {
				log.Warn("no Tailscale address yet; phones answer through the relay")
			}
		}
	}
	ok = true
	return d, nil
}

func (d *Daemon) Identity() *proto.Identity { return d.id }
func (d *Daemon) RelayURL() string          { return d.cfg.RelayURL }
func (d *Daemon) Pending() int              { return d.broker.Pending() }
func (d *Daemon) Store() *store.Store       { return d.store }
func (d *Daemon) AgentAddr() string         { return d.agentL.Addr().String() }

// Endpoints are the reply endpoints live right now.
func (d *Daemon) Endpoints() []string { return d.inboxes.Endpoints() }

// InboxAddrs lists bound inbox addresses.
func (d *Daemon) InboxAddrs() []string { return d.inboxes.Addrs() }

// Refresh re-discovers Tailscale addresses and reconciles inbox listeners
// (auto mode only).
func (d *Daemon) Refresh(ctx context.Context) {
	if !d.dynamic {
		return
	}
	d.stateMu.Lock()
	d.lastScan = time.Now()
	d.stateMu.Unlock()
	info, err := d.discover(ctx)
	if err != nil && !errors.Is(err, tailnet.ErrNoTailnet) {
		d.log.Warn("tailscale discovery failed; keeping current inbox", "err", err)
		return
	}
	d.inboxes.apply(info)
}

// recheck asks the watcher for an early re-discovery (non-blocking).
func (d *Daemon) recheck() {
	select {
	case d.kick <- struct{}{}:
	default:
	}
}

func (d *Daemon) endpointsChanged(eps []string) {
	d.stateMu.Lock()
	running := d.running
	d.stateMu.Unlock()
	if running {
		d.saveState(eps)
	}
}

func (d *Daemon) saveState(eps []string) {
	if err := writeState(d.paths.State(), State{PID: os.Getpid(), Endpoints: eps, Updated: time.Now().UTC()}); err != nil {
		d.log.Warn("cannot write state file", "err", err)
	}
}

// relayPush wakes the phone through the relay: the envelope inline when the
// APNs payload fits, else the fetch path (PROTOCOL.md §6.3).
func (d *Daemon) relayPush(ctx context.Context, p store.Phone, env *proto.Envelope) error {
	if d.relay == nil {
		return ErrNoRelay
	}
	if p.APNs == "" {
		// PROTOCOL.md §3.4: the phone has not registered for push yet.
		return fmt.Errorf("phone %q has no push token yet: open Silo on the phone and allow notifications", p.Name)
	}
	if relay.APNSPayloadSize(env) <= relay.MaxInlinePayload {
		_, err := d.relay.Push(ctx, p.APNs, p.APNsEnv, env)
		if !errors.Is(err, relay.ErrTooLarge) {
			return err
		}
		d.log.Info("relay refused the push as too large; using the fetch path", "req", env.ID)
	}
	return d.pushFetch(ctx, p, env)
}

// pushFetch stashes the envelope in the relay (it is also served from the
// inbox outbox while pending) and pushes only the fetch metadata.
func (d *Daemon) pushFetch(ctx context.Context, p store.Phone, env *proto.Envelope) error {
	eps := d.inboxes.Endpoints()
	stashErr := d.relay.Stash(ctx, env)
	if stashErr != nil {
		d.log.Warn("relay stash failed", "req", env.ID, "err", stashErr)
		if len(eps) == 0 {
			return fmt.Errorf("silo: request too large for a push and nowhere for the phone to fetch it: %w", stashErr)
		}
	}
	f := msg.Fetch{V: 1, From: d.id.ID(), To: env.To, ID: env.ID, Endpoints: eps, Relay: stashErr == nil}
	if _, err := d.relay.PushFetch(ctx, p.APNs, p.APNsEnv, f); err != nil {
		return err
	}
	d.log.Info("large sign request: sent fetch push", "req", env.ID, "endpoints", len(eps), "stashed", f.Relay)
	return nil
}

// Close releases listeners (only needed when Run is not called).
func (d *Daemon) Close() {
	if d.agentL != nil {
		_ = d.agentL.Close()
	}
	if d.inboxes != nil {
		d.inboxes.close()
	}
}

// acceptRelayEnvelope applies the global relay rate limit.
func (d *Daemon) acceptRelayEnvelope() bool {
	d.relayMu.Lock()
	defer d.relayMu.Unlock()
	now := time.Now()
	if d.relayNow != nil {
		now = d.relayNow()
	}
	if ok, _ := d.relayBucket.Allow(now); ok {
		return true
	}
	d.relayDropped++
	if now.Sub(d.relayDropLog) >= relayDropLogEvery {
		d.log.Warn("dropping relay envelopes over the rate limit", "dropped", d.relayDropped, "limit_per_s", relayEnvelopeRate)
		d.relayDropLog, d.relayDropped = now, 0
	}
	return false
}

// Run serves until ctx ends or a listener fails.
func (d *Daemon) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup

	d.stateMu.Lock()
	d.running = true
	d.stateMu.Unlock()
	d.saveState(d.inboxes.Endpoints())
	defer os.Remove(d.paths.State())

	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := d.agent.Serve(ctx, d.agentL); err != nil {
			select {
			case d.errc <- fmt.Errorf("agent listener: %w", err):
			default:
			}
		}
	}()
	d.log.Info("ssh agent listening", "addr", d.agentL.Addr().String())
	d.log.Info("reply endpoints", "endpoints", d.inboxes.Endpoints(), "relay", d.relay != nil, "auto", d.dynamic)

	if d.dynamic {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d.watch(ctx)
		}()
	}

	if d.relay != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = d.relay.RunWebSocket(ctx, func(ctx context.Context, frame []byte) {
				if !d.acceptRelayEnvelope() {
					return
				}
				_, _ = d.inbox.Process(ctx, frame) // Process logs the outcome
			})
		}()
	}

	var err error
	select {
	case <-ctx.Done():
	case err = <-d.errc:
	}
	cancel()
	d.inboxes.close()
	_ = d.agentL.Close()
	wg.Wait()
	return err
}

func (d *Daemon) watch(ctx context.Context) {
	tick := d.tick
	if tick == nil {
		t := time.NewTicker(d.interval)
		defer t.Stop()
		tick = t.C
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick:
		case <-d.kick:
			d.stateMu.Lock()
			recent := time.Since(d.lastScan) < minRecheckGap
			d.stateMu.Unlock()
			if recent {
				continue
			}
		}
		d.Refresh(ctx)
	}
}
