package testphone

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"

	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/proto"
)

// ErrStaleRelayUpdate: not newer than the last relay_update applied (§4.6).
var ErrStaleRelayUpdate = errors.New("testphone: relay_update older than the last one applied")

// RelayMove is what HandleRelayUpdate changed, for FinishRelayMove.
type RelayMove struct {
	DesktopID string
	From, To  string // previous and new primary relay ("" = none)
	// FromList / ToList are the whole lists (§6.8), primary first.
	FromList, ToList []string
	Reply            msg.Reply
}

// relayList checks a relay_update's list as a phone does (§6.8:
// msg.RelayUpdate.List), except that http relay URLs are accepted, for
// loopback development relays.
func relayList(u msg.RelayUpdate) ([]string, error) {
	ok := func(s string) bool {
		r, err := url.Parse(s)
		return err == nil && (r.Scheme == "https" || r.Scheme == "http") && r.Host != ""
	}
	if u.Relays == nil {
		if u.Relay == "" {
			return nil, nil
		}
		if !ok(u.Relay) {
			return nil, fmt.Errorf("testphone: bad relay %q", u.Relay)
		}
		return []string{u.Relay}, nil
	}
	if u.Relay == "" || len(u.Relays) == 0 || len(u.Relays) > msg.MaxRelays ||
		msg.NormalizeRelayURL(u.Relays[0]) != msg.NormalizeRelayURL(u.Relay) {
		return nil, fmt.Errorf("testphone: bad relays %q (relay %q)", u.Relays, u.Relay)
	}
	seen := map[string]bool{}
	for _, r := range u.Relays {
		n := msg.NormalizeRelayURL(r)
		if !ok(r) || seen[n] {
			return nil, fmt.Errorf("testphone: bad relay %q in relays", r)
		}
		seen[n] = true
	}
	return slices.Clone(u.Relays), nil
}

// HandleRelayUpdate applies a relay_update from a confirmed desktop (§4.6):
// new relay (or none), endpoints from reply when given, ordering by ts. A
// phone with msg.FeatureRelays also keeps the relay list (§6.8); others use
// the primary only. Unlike the app it accepts http relay URLs, for loopback
// development relays.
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
	list := []string(nil)
	if msg.HasFeature(p.features(), msg.FeatureRelays) {
		if list, err = relayList(u); err != nil {
			return RelayMove{}, err
		}
	} else if list, err = relayList(msg.RelayUpdate{Relay: u.Relay}); err != nil {
		return RelayMove{}, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if env.TS <= d.relayUpdatedAt {
		return RelayMove{}, ErrStaleRelayUpdate
	}
	m := RelayMove{DesktopID: d.ID, From: d.Relay, To: u.Relay, FromList: d.RelayList(), ToList: list, Reply: u.Reply}
	d.Relay, d.relayUpdatedAt = u.Relay, env.TS
	d.Relays = nil
	if len(list) > 1 {
		d.Relays = list
	}
	if len(u.Reply.Endpoints) > 0 {
		d.Endpoints = append([]string(nil), u.Reply.Endpoints...)
	}
	return m, nil
}

// FinishRelayMove does what the app does after a relay_update: register at
// every new relay, send phone_update (fresh grant if at least one relay took
// the registration, none without a relay) to the reply endpoints and then the
// new relays in order, and at each relay that left the list unregister if no
// other desktop uses it, else revoke this desktop's grants there.
func (p *Phone) FinishRelayMove(ctx context.Context, m RelayMove) (via string, code int, err error) {
	d := p.Desktop(m.DesktopID)
	if d == nil {
		return "", 0, ErrUnknownDesktop
	}
	to := m.ToList
	if to == nil && m.To != "" {
		to = []string{m.To}
	}
	var g *msg.Grant
	registered := 0
	var regErr error
	for _, r := range to {
		if err := p.Register(ctx, r); err != nil {
			regErr = err
			continue
		}
		registered++
	}
	if len(to) > 0 && registered == 0 {
		return "", 0, regErr
	}
	if registered > 0 {
		if g, err = p.grant(d.ID); err != nil {
			return "", 0, err
		}
	}
	pt, err := json.Marshal(msg.PhoneUpdate{Phone: p.Info(), Keys: p.KeyInfos(), Grant: g, Features: p.features()})
	if err != nil {
		return "", 0, err
	}
	env, err := proto.Seal(p.Identity, d.Peer, proto.KindPhoneUpdate, proto.RandomID(), p.now(), pt)
	if err != nil {
		return "", 0, err
	}
	via, code, err = DeliverVia(ctx, m.Reply.Endpoints, to, d.ID, m.Reply.Relay, env)
	if err != nil {
		return via, code, err
	}
	from := m.FromList
	if from == nil && m.From != "" {
		from = []string{m.From}
	}
	for _, old := range from {
		if slices.ContainsFunc(to, func(r string) bool { return msg.NormalizeRelayURL(r) == msg.NormalizeRelayURL(old) }) {
			continue
		}
		var e error
		if p.relayInUse(old) {
			e = p.Revoke(ctx, old, d.ID)
		} else {
			e = p.Unregister(ctx, old)
		}
		if e != nil && err == nil {
			err = e
		}
	}
	return via, code, err
}

func (p *Phone) relayInUse(relay string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, d := range p.desktops {
		if slices.Contains(d.RelayList(), relay) {
			return true
		}
	}
	return false
}
