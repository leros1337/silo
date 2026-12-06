package testphone

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"

	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/proto"
)

// ErrStaleRelayUpdate: not newer than the last relay_update applied (§4.6).
var ErrStaleRelayUpdate = errors.New("testphone: relay_update older than the last one applied")

// RelayMove is what HandleRelayUpdate changed, for FinishRelayMove.
type RelayMove struct {
	DesktopID string
	From, To  string // previous and new relay ("" = none)
	Reply     msg.Reply
}

// HandleRelayUpdate applies a relay_update from a confirmed desktop (§4.6):
// new relay (or none), endpoints from reply when given, ordering by ts. Unlike
// the app it accepts http relay URLs, for loopback development relays.
func (p *Phone) HandleRelayUpdate(env *proto.Envelope) (RelayMove, error) {
	if env.Kind != proto.KindRelayUpdate {
		return RelayMove{}, fmt.Errorf("testphone: unexpected kind %q", env.Kind)
	}
	d := p.Desktop(env.From)
	if d == nil {
		return RelayMove{}, ErrUnknownDesktop
	}
	if !p.IsConfirmed(d.ID) {
		return RelayMove{}, errors.New("testphone: relay_update from an unconfirmed desktop")
	}
	pt, err := proto.Open(p.Identity, d.Peer, env, p.now())
	if err != nil {
		return RelayMove{}, err
	}
	var u msg.RelayUpdate
	if err := json.Unmarshal(pt, &u); err != nil {
		return RelayMove{}, err
	}
	if u.Relay != "" {
		r, err := url.Parse(u.Relay)
		if err != nil || (r.Scheme != "https" && r.Scheme != "http") || r.Host == "" {
			return RelayMove{}, fmt.Errorf("testphone: bad relay %q", u.Relay)
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if env.TS <= d.relayUpdatedAt {
		return RelayMove{}, ErrStaleRelayUpdate
	}
	m := RelayMove{DesktopID: d.ID, From: d.Relay, To: u.Relay, Reply: u.Reply}
	d.Relay, d.relayUpdatedAt = u.Relay, env.TS
	if len(u.Reply.Endpoints) > 0 {
		d.Endpoints = append([]string(nil), u.Reply.Endpoints...)
	}
	return m, nil
}

// FinishRelayMove does what the app does after a relay_update: register at
// the new relay, send phone_update (fresh grant, none without a relay) to the
// reply endpoints and then the new relay, and at the old relay unregister if
// no other desktop uses it, else revoke this desktop's grants there.
func (p *Phone) FinishRelayMove(ctx context.Context, m RelayMove) (via string, code int, err error) {
	d := p.Desktop(m.DesktopID)
	if d == nil {
		return "", 0, ErrUnknownDesktop
	}
	var g *msg.Grant
	if m.To != "" {
		if err := p.Register(ctx, m.To); err != nil {
			return "", 0, err
		}
		if g, err = p.grant(d.ID); err != nil {
			return "", 0, err
		}
	}
	pt, err := json.Marshal(msg.PhoneUpdate{Phone: p.Info(), Keys: p.KeyInfos(), Grant: g})
	if err != nil {
		return "", 0, err
	}
	env, err := proto.Seal(p.Identity, d.Peer, proto.KindPhoneUpdate, proto.RandomID(), p.now(), pt)
	if err != nil {
		return "", 0, err
	}
	via, code, err = Deliver(ctx, m.Reply.Endpoints, m.To, d.ID, m.Reply.Relay, env)
	if err != nil {
		return via, code, err
	}
	if m.From != "" && m.From != m.To {
		if p.relayInUse(m.From) {
			err = p.Revoke(ctx, m.From, d.ID)
		} else {
			err = p.Unregister(ctx, m.From)
		}
	}
	return via, code, err
}

func (p *Phone) relayInUse(relay string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, d := range p.desktops {
		if d.Relay == relay {
			return true
		}
	}
	return false
}
