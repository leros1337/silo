package daemon

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/leros1337/silo/agent/internal/config"
	"github.com/leros1337/silo/agent/internal/relay"
	"github.com/leros1337/silo/agent/internal/relaymove"
	"github.com/leros1337/silo/agent/internal/store"
	"github.com/leros1337/silo/agent/internal/tombstone"
	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/proto"
	"github.com/leros1337/silo/proto/go/relayapi"
)

// relayConn is one of the desktop's relays (§6.8): its client, the cached
// GET /v1/info and whether its WebSocket is attached.
type relayConn struct {
	url    string
	client *relay.Client

	mu        sync.Mutex
	info      *relayapi.Info
	connected bool
}

func (rc *relayConn) cachedInfo() (relayapi.Info, bool) {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if rc.info == nil {
		return relayapi.Info{}, false
	}
	return *rc.info, true
}

// RelayState is one relay as `silo-agent status` shows it.
type RelayState struct {
	URL       string `json:"url"`
	Connected bool   `json:"connected"`
}

// RelayURL is the primary relay ("" = none).
func (d *Daemon) RelayURL() string { return d.cfg.RelayURL }

// RelayURLs is the relay list, primary first.
func (d *Daemon) RelayURLs() []string { return d.cfg.Relays() }

// RelayStates reports each relay's WebSocket, primary first.
func (d *Daemon) RelayStates() []RelayState {
	out := make([]RelayState, 0, len(d.relays))
	for _, rc := range d.relays {
		rc.mu.Lock()
		out = append(out, RelayState{URL: rc.url, Connected: rc.connected})
		rc.mu.Unlock()
	}
	return out
}

// RelayInfo returns the primary relay's cached GET /v1/info result.
func (d *Daemon) RelayInfo() (relayapi.Info, bool) {
	if len(d.relays) == 0 {
		return relayapi.Info{}, false
	}
	return d.relays[0].cachedInfo()
}

// refreshRelayInfo fetches and caches GET /v1/info of every relay and
// returns the first error.
func (d *Daemon) refreshRelayInfo(ctx context.Context) error {
	if len(d.relays) == 0 {
		return ErrNoRelay
	}
	var first error
	for _, rc := range d.relays {
		if err := d.refreshInfo(ctx, rc); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// refreshInfo fetches and caches one relay's GET /v1/info (startup, reconnects).
func (d *Daemon) refreshInfo(ctx context.Context, rc *relayConn) error {
	info, err := rc.client.Info(ctx)
	if err != nil {
		d.log.Warn("relay info unavailable", "relay", rc.url, "err", err)
		return err
	}
	rc.mu.Lock()
	prev := rc.info
	rc.info = &info
	rc.mu.Unlock()
	if prev == nil || prev.Mode != info.Mode || prev.Push != info.Push || !slices.Equal(prev.APNsTopics, info.APNsTopics) {
		d.log.Info("relay", "url", rc.url, "role", d.role(rc), "impl", info.Impl, "version", info.Version, "mode", info.Mode,
			"push", info.Push, "topics", info.APNsTopics, "upstream", info.Upstream)
		switch info.Push {
		case relayapi.PushNone:
			d.log.Warn("this relay sends no notifications: phones are not woken through it; requests only reach a phone with Silo open", "relay", rc.url)
		case relayapi.PushUpstream:
			d.log.Info("relay forwards pushes upstream; sending fetch notices only", "relay", rc.url)
		}
	}
	return nil
}

func (d *Daemon) role(rc *relayConn) string {
	if len(d.relays) > 0 && d.relays[0] == rc {
		return "primary"
	}
	return "backup"
}

func (d *Daemon) relayConnected(rc *relayConn) {
	rc.mu.Lock()
	rc.connected = true
	rc.mu.Unlock()
	d.saveRelayState()
	d.recheck()
	go func() {
		// No deadline across the wait for retryMu and all the items: each
		// retried push has its own budget (retryItemTimeout).
		ctx := d.backgroundCtx()
		d.retryTombstones(ctx)
		d.retryMoves(ctx)
	}()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = d.refreshInfo(ctx, rc)
	}()
}

// backgroundCtx ends when Run returns (Background before Run).
func (d *Daemon) backgroundCtx() context.Context {
	d.stateMu.Lock()
	defer d.stateMu.Unlock()
	if d.runCtx != nil {
		return d.runCtx
	}
	return context.Background()
}

// itemCtx bounds one retried push.
func (d *Daemon) itemCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, d.retryItemTimeout)
}

func (d *Daemon) relayDisconnected(rc *relayConn) {
	rc.mu.Lock()
	rc.connected = false
	rc.mu.Unlock()
	d.saveRelayState()
}

// connsFor maps relay URLs to connections: the daemon's own for its relays
// (cached info), one-off clients for others (e.g. the previous list of a move).
func (d *Daemon) connsFor(urls []string) []*relayConn {
	out := make([]*relayConn, 0, len(urls))
	for _, u := range urls {
		i := slices.IndexFunc(d.relays, func(rc *relayConn) bool { return config.SameRelay(rc.url, u) })
		if i >= 0 {
			out = append(out, d.relays[i])
			continue
		}
		out = append(out, &relayConn{url: u, client: &relay.Client{BaseURL: u, Identity: d.id, Now: d.now}})
	}
	return out
}

// relayPush wakes the phone through the desktop's relays.
func (d *Daemon) relayPush(ctx context.Context, p store.Phone, env *proto.Envelope) error {
	return d.pushThrough(ctx, d.relays, p, env)
}

// pushThrough wakes the phone through relays in order with failover (§6.8):
// the envelope inline when the APNs payload fits, else the fetch path (§6.3)
// with a stash at each relay before pushing there.
func (d *Daemon) pushThrough(ctx context.Context, conns []*relayConn, p store.Phone, env *proto.Envelope) error {
	if len(conns) == 0 {
		return ErrNoRelay
	}
	if p.Grant == nil {
		return fmt.Errorf("%w (phone %q)", ErrNoGrant, p.Name)
	}
	tooLarge := false // sticky: once a relay said 413, the rest get the fetch path
	i, err := relay.Failover(ctx, len(conns), func(ctx context.Context, i int) error {
		err := d.pushOne(ctx, conns[i], p, env, &tooLarge)
		if relay.MoveOn(err) && i+1 < len(conns) && ctx.Err() == nil {
			d.log.Warn("relay push failed; trying the next relay", "relay", conns[i].url, "next", conns[i+1].url,
				"kind", env.Kind, "err", err)
		}
		return err
	})
	if err == nil && i > 0 {
		d.log.Info("pushed through a backup relay", "relay", conns[i].url, "kind", env.Kind, "phone", p.Name)
	}
	return d.pushError(err)
}

// pushOne pushes through one relay.
func (d *Daemon) pushOne(ctx context.Context, rc *relayConn, p store.Phone, env *proto.Envelope, tooLarge *bool) error {
	if env.Kind != proto.KindSignRequest {
		// pair_ack, pair_revoke, relay_update: small and not a pending
		// sign request, so always inline (the fetch path only serves those).
		_, err := rc.client.Push(ctx, p.ID, *p.Grant, env)
		return err
	}
	info, _ := rc.cachedInfo()
	switch {
	case *tooLarge:
	case info.Push == relayapi.PushUpstream:
		// §6.4: an upstream-mode relay forwards pushes verbatim; send only
		// fetch notices so the upstream never sees even ciphertext.
	case relay.APNSPayloadSize(env) <= relay.MaxInlinePayload:
		_, err := rc.client.Push(ctx, p.ID, *p.Grant, env)
		if !errors.Is(err, relay.ErrTooLarge) {
			return err
		}
		d.log.Info("relay refused the push as too large; using the fetch path", "relay", rc.url, "req", env.ID)
		*tooLarge = true
	default:
		*tooLarge = true
	}
	return d.pushFetch(ctx, rc, p, env)
}

// pushFetch stashes the envelope at this relay (it is also served from the
// inbox outbox while pending) and pushes only the fetch metadata there.
func (d *Daemon) pushFetch(ctx context.Context, rc *relayConn, p store.Phone, env *proto.Envelope) error {
	eps := d.inboxes.Endpoints()
	stashErr := rc.client.Stash(ctx, env)
	if stashErr != nil {
		d.log.Warn("relay stash failed", "relay", rc.url, "req", env.ID, "err", stashErr)
		if len(eps) == 0 {
			return fmt.Errorf("silo: request too large for a push and nowhere for the phone to fetch it: %w", stashErr)
		}
	}
	// The fetch notice travels unencrypted through the relay and APNs, so it
	// names this desktop's (Tailscale) endpoints only when the relay stash
	// failed and the outbox is the phone's only way to get the request.
	notice := []string{}
	if stashErr != nil {
		notice = eps
	}
	f := msg.Fetch{V: 1, From: d.id.ID(), To: env.To, ID: env.ID, Endpoints: notice, Relay: stashErr == nil}
	if _, err := rc.client.PushFetch(ctx, p.ID, *p.Grant, f); err != nil {
		return err
	}
	d.log.Info("large sign request: sent fetch push", "relay", rc.url, "req", env.ID, "endpoints", len(notice), "stashed", f.Relay)
	return nil
}

// pushError logs relay rate limiting with its Retry-After.
func (d *Daemon) pushError(err error) error {
	var rl *relay.RateLimitError
	if errors.As(err, &rl) {
		d.log.Warn("relay rate limited the push", "retry_after", rl.RetryAfter)
	}
	return err
}

// tombPush delivers a pair_revoke through the relays in force when the
// phone was unpaired (nil: tombstones from before v1.2, the current ones).
func (d *Daemon) tombPush(ctx context.Context, relays []string, p store.Phone, env *proto.Envelope) error {
	ctx, cancel := d.itemCtx(ctx)
	defer cancel()
	if relays == nil || config.SameRelays(relays, d.cfg.Relays()) {
		return d.pusher.Push(ctx, p, env)
	}
	return d.pushThrough(ctx, d.connsFor(relays), p, env)
}

// Unpair forgets a phone and tells it with pair_revoke (tombstone + retries
// when it can't be reached now), §4.5.
func (d *Daemon) Unpair(ctx context.Context, phoneID string) (tombstone.Result, error) {
	return tombstone.Unpair(ctx, d.id, d.store, d.tombs, phoneID, d.cfg.Relays(), d.tombPush, d.now())
}

// retryTombstones re-sends pending pair_revokes (startup, relay reconnect).
// Runs are serialised: every relay's reconnect triggers one, and a later run
// must see what an earlier one delivered instead of pushing it again.
func (d *Daemon) retryTombstones(ctx context.Context) {
	d.retryMu.Lock()
	defer d.retryMu.Unlock()
	delivered, expired, pending := tombstone.RetryAll(ctx, d.id, d.tombs, d.tombPush, d.now(), d.log.With("component", "unpair"))
	if delivered+expired+pending > 0 {
		d.log.Info("unpaired phones", "told", delivered, "gave_up", expired, "still_pending", pending)
	}
}

// pushVia pushes a relay_update through the relays of a move, in order with
// failover: the daemon's own connections where they match, one-off clients
// for the others.
func (d *Daemon) pushVia(ctx context.Context, via []string, p store.Phone, env *proto.Envelope) error {
	ctx, cancel := d.itemCtx(ctx)
	defer cancel()
	return d.pushThrough(ctx, d.connsFor(via), p, env)
}

func (d *Daemon) reply() msg.Reply {
	return msg.Reply{Endpoints: d.inboxes.Endpoints(), Relay: len(d.relays) > 0}
}

// retryMoves re-sends relay_updates the previous relays have not taken yet
// (startup, relay reconnect, every movesRetryEvery), §4.6. Serialised like
// retryTombstones.
func (d *Daemon) retryMoves(ctx context.Context) {
	d.retryMu.Lock()
	defer d.retryMu.Unlock()
	pushed, done, failed, pending := relaymove.RetryAll(ctx, d.id, d.moves, d.reply(), d.pushVia, d.now(), d.log.With("component", "relay-move"))
	if pushed+done+failed+pending > 0 {
		d.log.Info("relay moves", "told", pushed+done, "gave_up", failed, "still_pending", pending)
	}
}

// phoneUpdated runs after a phone_update was stored: it completes the
// phone's relay move, and tells a phone that newly supports backup relays
// the whole list (§6.8), so existing pairings learn them without re-pairing.
func (d *Daemon) phoneUpdated(prev, next store.Phone) {
	if ok, _ := d.moves.CompleteIfMoved(next); ok {
		d.log.Info("phone moved to the new relays", "phone", next.Name, "relays", d.cfg.Relays(), "push", next.Grant != nil)
	}
	if !prev.Supports(msg.FeatureRelays) && next.Supports(msg.FeatureRelays) {
		go d.tellRelays(next, "now supports backup relays")
	}
}

// tellRelays sends a phone that supports backup relays the desktop's list
// (§6.8) when there are backups, as a relay_update tracked like a move (§4.6).
func (d *Daemon) tellRelays(p store.Phone, why string) {
	list := d.cfg.Relays()
	if len(list) < 2 || !p.Supports(msg.FeatureRelays) || p.Grant == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	r, err := relaymove.Tell(ctx, d.id, p, d.moves, list, d.reply(), d.pushVia, d.now())
	switch {
	case err != nil:
		d.log.Warn("cannot record the backup relays for the phone", "phone", p.Name, "err", err)
	case r.Outcome == relaymove.Pushed:
		d.log.Info("told the phone about the backup relays", "phone", p.Name, "why", why, "relays", list)
	case r.Outcome == relaymove.Pending:
		d.log.Warn("could not tell the phone about the backup relays yet; retrying", "phone", p.Name, "err", r.Err)
	default:
		d.log.Warn("could not tell the phone about the backup relays", "phone", p.Name, "outcome", r.Outcome, "err", r.Err)
	}
}
