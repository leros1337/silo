// Package daemon wires the agent together: local agent listener, inbox HTTP
// server(s), relay WebSocket, broker and store. `silo-agent start` and the
// end-to-end tests both use it.
package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/leros1337/silo/agent/internal/fsutil"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/leros1337/silo/agent/internal/actions"
	"github.com/leros1337/silo/agent/internal/broker"
	"github.com/leros1337/silo/agent/internal/config"
	"github.com/leros1337/silo/agent/internal/inbox"
	"github.com/leros1337/silo/agent/internal/listener"
	"github.com/leros1337/silo/agent/internal/notify"
	"github.com/leros1337/silo/agent/internal/pairing"
	"github.com/leros1337/silo/agent/internal/ratelimit"
	"github.com/leros1337/silo/agent/internal/relay"
	"github.com/leros1337/silo/agent/internal/relaymove"
	"github.com/leros1337/silo/agent/internal/replay"
	"github.com/leros1337/silo/agent/internal/sshagent"
	"github.com/leros1337/silo/agent/internal/store"
	"github.com/leros1337/silo/agent/internal/tailnet"
	"github.com/leros1337/silo/agent/internal/tombstone"
	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/proto"
)

// ErrNoRelay is returned when a phone must be woken but no relay is configured.
var ErrNoRelay = errors.New("silo: no relay_url configured, cannot wake the phone")

// ErrNoGrant: the phone paired without a push grant (it could not register
// with a relay), so the desktop cannot wake it (§4.3).
var ErrNoGrant = errors.New("silo: phone has not authorised push through the relay; open Silo on the phone")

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
	// PairHold bounds the wait for the pairing decision (default 125 s).
	PairHold time.Duration
	// StoreWatchInterval is how often the daemon checks phones.json for
	// phones removed by another process (`silo-agent unpair`), default 1 s.
	StoreWatchInterval time.Duration
	// Notifications shows sign requests on the desktop; default: the
	// platform's notifications when config.json has them on (nil there = none).
	Notifications notify.Poster
}

const (
	// movesRetryEvery retries undelivered relay_updates while the daemon runs
	// (also without a relay of its own, where no reconnect triggers it).
	movesRetryEvery = 15 * time.Minute
	// retryItemTimeout: one retried relay_update / pair_revoke may try every
	// relay of its list (each push times out after 15 s).
	retryItemTimeout     = 60 * time.Second
	defaultWatchInterval = 30 * time.Second
	// minRecheckGap rate-limits extra re-discovery after push failures /
	// relay reconnects.
	minRecheckGap = 5 * time.Second
	// Relay WebSocket envelopes are limited per sender (§6.1): each paired
	// phone (valid signature) has its own bucket; everything else shares one.
	relayPhoneRate    = 20
	relayPhoneBurst   = 40
	relayUnknownRate  = 5
	relayUnknownBurst = 10
	relayMaxPhones    = 256
	relayDropLogEvery = 10 * time.Second
)

// Daemon is a running agent.
type Daemon struct {
	notifier *notify.Notifier // nil: notifications off or unavailable
	cfg      config.Config
	id       *proto.Identity
	log      *slog.Logger
	paths    config.Paths
	store    *store.Store
	broker   *broker.Broker
	inbox    *inbox.Handler
	agent    *sshagent.Server
	relays   []*relayConn // primary first (§6.8)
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

	// stateWriteMu serialises agent-state.json writes; stateEps are the
	// endpoints last written.
	stateWriteMu sync.Mutex
	stateEps     []string

	// retryMu serialises tombstone and relay-move retries.
	retryMu sync.Mutex
	// retryItemTimeout bounds each retried push (every relay of its list),
	// so one dead relay does not starve the items after it.
	retryItemTimeout time.Duration
	// runCtx ends when Run returns (background retries use it).
	runCtx context.Context

	now    func() time.Time
	pusher broker.Pusher
	tombs  *tombstone.Store
	moves  *relaymove.Store

	storeWatch time.Duration

	relayMu      sync.Mutex
	relayNow     func() time.Time
	relayUnknown *ratelimit.Bucket
	relayPhones  map[string]*ratelimit.Bucket
	relayDropped map[string]int // class -> drops since the last log line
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
		tick: o.Tick, interval: o.WatchInterval, kick: make(chan struct{}, 1), errc: make(chan error, 4), now: now,
		relayUnknown: ratelimit.NewBucket(relayUnknownRate, relayUnknownBurst, time.Now()),
		relayPhones:  map[string]*ratelimit.Bucket{}, relayDropped: map[string]int{}, retryItemTimeout: retryItemTimeout}
	if d.discover == nil {
		d.discover = DefaultDiscover
	}
	if d.interval <= 0 {
		d.interval = defaultWatchInterval
	}

	for _, w := range o.Config.RelayWarnings {
		log.Warn("config.json: "+w, "fix", "silo-agent relay set")
	}
	for _, u := range o.Config.Relays() {
		rc := &relayConn{url: u}
		rc.client = &relay.Client{BaseURL: u, Identity: o.Identity, Now: now,
			Log: log.With("component", "relay", "relay", u), OnConnect: func() { d.relayConnected(rc) },
			OnDisconnect: func(error) { d.relayDisconnected(rc) }}
		d.relays = append(d.relays, rc)
	}
	pusher := o.Pusher
	if pusher == nil {
		pusher = broker.PusherFunc(d.relayPush)
	}
	d.pusher = pusher
	d.tombs = &tombstone.Store{Path: paths.Tombstones()}
	d.moves = &relaymove.Store{Path: paths.RelayMoves()}
	d.storeWatch = o.StoreWatchInterval
	if d.storeWatch <= 0 {
		d.storeWatch = time.Second
	}
	recheckingPusher := broker.PusherFunc(func(ctx context.Context, p store.Phone, env *proto.Envelope) error {
		err := pusher.Push(ctx, p, env)
		if err != nil {
			d.recheck() // maybe the network changed under us
		}
		return err
	})

	d.notifier = newNotifier(o, log.With("component", "notify"))
	d.broker = broker.New(broker.Config{
		Identity: o.Identity, Phones: st, Pusher: recheckingPusher, Timeout: o.Config.RequestTimeout.D(), Now: now,
		Reply: func() msg.Reply { return msg.Reply{Endpoints: d.inboxes.Endpoints(), Relay: len(d.relays) > 0} },
		Log:   log.With("component", "broker"), MaxPending: o.Config.MaxPendingRequests,
		KeyRatePerMinute: o.Config.SignRequestsPerMinute, OnEvent: d.notifier.Event,
	})
	d.inbox = &inbox.Handler{
		Identity: o.Identity, Store: st, Replay: replay.New(replay.DefaultTTL, now), Broker: d.broker,
		Pairing: &pairing.Coordinator{Verifier: &pairing.Verifier{Path: paths.Pairing()}, Store: st, DesktopID: o.Identity.ID(),
			Hold: o.PairHold, Now: now, OnDecided: d.pairDecided, Log: log.With("component", "pairing")},
		PairHold: o.PairHold,
		Now:      now, Log: log.With("component", "inbox"),
		Limiter: ratelimit.NewLimiter(ratelimit.Config{}), MaxInFlight: inboxMaxInFlight,
		Outbox: d.broker.Outbox,
		OnPhoneRevoked: func(p store.Phone) {
			if n := d.broker.FailPhone(p.ID, broker.ErrPhoneUnpaired); n > 0 {
				log.Info("failed pending sign requests of the unpaired phone", "phone", p.Name, "requests", n)
			}
			_ = d.moves.Remove(p.ID)
		},
		OnPhoneUpdated: d.phoneUpdated,
	}
	runner := &actions.Runner{Keys: st, Signer: d.broker, Desktop: o.Config.Name, Log: log.With("component", "actions")}
	if exe, err := os.Executable(); err == nil {
		runner.SSHPipe = exe // git runs ssh through silo-agent ssh-pipe on Windows
	}
	actionStore := &actions.Store{Path: paths.Actions()}
	d.agent = &sshagent.Server{Keys: st, Signer: d.broker, Desktop: o.Config.Name, Log: log.With("component", "agent"),
		RunAction: func(ctx context.Context, name string, caller *msg.Process) []byte {
			raw, _ := json.Marshal(runner.RunNamed(ctx, actionStore, name, caller))
			return raw
		}}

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
			if len(d.relays) == 0 {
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
	d.stateWriteMu.Lock()
	defer d.stateWriteMu.Unlock()
	d.stateEps = eps
	d.writeStateLocked()
}

// saveRelayState rewrites the state file after a relay WebSocket came or went.
func (d *Daemon) saveRelayState() {
	d.stateMu.Lock()
	running := d.running
	d.stateMu.Unlock()
	if !running {
		return
	}
	d.stateWriteMu.Lock()
	defer d.stateWriteMu.Unlock()
	d.writeStateLocked()
}

func (d *Daemon) writeStateLocked() {
	s := State{PID: os.Getpid(), Endpoints: d.stateEps, Relays: d.RelayStates(), Updated: time.Now().UTC()}
	if err := writeState(d.paths.State(), s); err != nil {
		d.log.Warn("cannot write state file", "err", err)
	}
}

// watchRemovedPhones fails in-flight sign requests whose phone is no longer
// in phones.json, e.g. removed by `silo-agent unpair` in another process
// (phone-initiated pair_revoke already fails them directly). It compares the
// broker's pending requests with the store on every tick instead of diffing
// snapshots, so a phone removed before the first tick is caught too.
func (d *Daemon) watchRemovedPhones(ctx context.Context) {
	names := map[string]string{}
	t := time.NewTicker(d.storeWatch)
	defer t.Stop()
	for {
		present := map[string]bool{}
		for _, p := range d.store.Phones() {
			present[p.ID], names[p.ID] = true, p.Name
		}
		for _, id := range d.broker.PendingPhones() {
			if present[id] {
				continue
			}
			if n := d.broker.FailPhone(id, broker.ErrPhoneUnpaired); n > 0 {
				name := names[id]
				if name == "" {
					name = id
				}
				d.log.Info("phone removed; failed its pending sign requests", "phone", name, "requests", n)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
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

// acceptRelayEnvelope applies the per-sender relay limits (§6.1): after a
// cheap shape check and signature verification, a paired phone uses its own
// bucket; unknown senders, bad signatures and pair_confirm share one.
func (d *Daemon) acceptRelayEnvelope(frame []byte) bool {
	class, phoneID := "unknown", ""
	var env proto.Envelope
	if json.Unmarshal(frame, &env) == nil && env.Kind != proto.KindPairConfirm && env.From != "" {
		if p, ok := d.store.Get(env.From); ok {
			if peer, err := p.Peer(); err == nil && proto.VerifySignature(peer, &env) == nil {
				class, phoneID = "phone", env.From
			}
		}
	}
	d.relayMu.Lock()
	defer d.relayMu.Unlock()
	now := time.Now()
	if d.relayNow != nil {
		now = d.relayNow()
	}
	bucket := d.relayUnknown
	if phoneID != "" {
		b, ok := d.relayPhones[phoneID]
		if !ok {
			if len(d.relayPhones) >= relayMaxPhones {
				clear(d.relayPhones) // only paired phones get here; stay bounded anyway
			}
			b = ratelimit.NewBucket(relayPhoneRate, relayPhoneBurst, now)
			d.relayPhones[phoneID] = b
		}
		bucket = b
	}
	if ok, _ := bucket.Allow(now); ok {
		return true
	}
	d.relayDropped[class]++
	if now.Sub(d.relayDropLog) >= relayDropLogEvery {
		d.log.Warn("dropping relay envelopes over the rate limit",
			"unknown", d.relayDropped["unknown"], "paired_phones", d.relayDropped["phone"])
		d.relayDropLog = now
		clear(d.relayDropped)
	}
	return false
}

// pairDecided runs when a pairing is decided: if the phone sent a grant, it
// learns the outcome from a pair_ack push (§5 step 6). Phones without a grant
// only get the HTTP answer.
func (d *Daemon) pairDecided(rec store.Phone, o pairing.Outcome) {
	if rec.Grant == nil {
		d.log.Info("pairing decided; no push grant, so no pair_ack", "phone", rec.Name, "outcome", o)
		return
	}
	status := msg.PairAckDeclined
	if o == pairing.OutcomePaired {
		status = msg.PairAckPaired
	}
	peer, err := rec.Peer()
	if err != nil {
		d.log.Warn("pair_ack: bad phone keys", "err", err)
		return
	}
	pt, _ := json.Marshal(msg.PairAck{Status: status})
	env, err := proto.Seal(d.id, peer, proto.KindPairAck, proto.RandomID(), d.now(), pt)
	if err != nil {
		d.log.Warn("pair_ack: seal failed", "err", err)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := d.pusher.Push(ctx, rec, env); err != nil {
		d.log.Warn("pair_ack push failed", "phone", rec.Name, "status", status, "err", err)
	} else {
		d.log.Info("pair_ack pushed", "phone", rec.Name, "status", status)
	}
	if o == pairing.OutcomePaired {
		// §6.8: the pairing link names only the primary; a phone that
		// supports backups learns the whole list right away.
		d.tellRelays(rec, "paired")
	}
}

// Run serves until ctx ends or a listener fails.
func (d *Daemon) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup

	d.stateMu.Lock()
	d.running = true
	d.runCtx = ctx
	d.stateMu.Unlock()
	d.saveState(d.inboxes.Endpoints())
	defer func() { _ = fsutil.Remove(d.paths.State()) }()

	if d.notifier != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d.notifier.Run(ctx)
		}()
	}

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
	d.log.Info("reply endpoints", "endpoints", d.inboxes.Endpoints(), "relays", len(d.relays), "auto", d.dynamic)

	if d.dynamic {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d.watch(ctx)
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		d.retryTombstones(ctx) // each item has its own time budget
		d.retryMoves(ctx)
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		t := time.NewTicker(movesRetryEvery)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				d.retryMoves(ctx)
			}
		}
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		d.watchRemovedPhones(ctx)
	}()

	// §6.8: a WebSocket to every relay, each reconnecting on its own;
	// envelopes from any of them go to the same handler.
	for _, rc := range d.relays {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ictx, icancel := context.WithTimeout(ctx, 10*time.Second)
			defer icancel()
			_ = d.refreshInfo(ictx, rc)
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = rc.client.RunWebSocket(ctx, func(ctx context.Context, frame []byte) {
				if !d.acceptRelayEnvelope(frame) {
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
