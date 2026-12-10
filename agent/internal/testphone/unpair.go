package testphone

import (
	"context"
	"encoding/json"
	"net/http"
	"sort"
	"time"

	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/proto"
)

// TombstoneMaxAge bounds how long the phone keeps trying to tell an
// unpaired desktop (§4.5).
const TombstoneMaxAge = 7 * 24 * time.Hour

// phoneTombstone is what the phone keeps of an unpaired desktop.
type phoneTombstone struct {
	desk    Desktop
	created time.Time
}

// Unpair forgets the desktop at once and tells it with pair_revoke
// (endpoints, then relay). If the desktop can't be reached, a tombstone is
// kept for RetryTombstones. delivered reports whether it is done.
func (p *Phone) Unpair(ctx context.Context, desktopID string) (bool, error) {
	d := p.Desktop(desktopID)
	if d == nil {
		return false, ErrUnknownDesktop
	}
	p.ForgetDesktop(desktopID)
	t := &phoneTombstone{desk: *d, created: p.now()}
	done, err := p.deliverRevoke(ctx, t)
	if err != nil || !done {
		p.mu.Lock()
		if p.tombs == nil {
			p.tombs = map[string]*phoneTombstone{}
		}
		p.tombs[desktopID] = t
		p.mu.Unlock()
		return false, nil
	}
	return true, nil
}

// deliverRevoke sends one freshly sealed pair_revoke. 202 means delivered;
// 404 / 401 mean the desktop already forgot us. Anything else: retry later.
func (p *Phone) deliverRevoke(ctx context.Context, t *phoneTombstone) (bool, error) {
	pt, _ := json.Marshal(msg.PairRevoke{Reason: msg.ReasonUnpaired})
	env, err := proto.Seal(p.Identity, t.desk.Peer, proto.KindPairRevoke, proto.RandomID(), p.now(), pt)
	if err != nil {
		return false, err
	}
	_, code, err := DeliverVia(ctx, t.desk.Endpoints, t.desk.RelayList(), t.desk.ID, true, env)
	if err != nil {
		return false, err
	}
	switch code {
	case http.StatusAccepted, http.StatusNotFound, http.StatusUnauthorized:
		return true, nil
	}
	return false, nil
}

// RetryTombstones re-sends pair_revoke to every tombstoned desktop (on app
// activation / reconnect), dropping delivered and expired ones.
func (p *Phone) RetryTombstones(ctx context.Context) (delivered, pending int) {
	p.mu.Lock()
	ts := make([]*phoneTombstone, 0, len(p.tombs))
	for _, t := range p.tombs {
		ts = append(ts, t)
	}
	p.mu.Unlock()
	for _, t := range ts {
		drop := false
		if p.now().Sub(t.created) > TombstoneMaxAge {
			drop = true
		} else if done, err := p.deliverRevoke(ctx, t); err == nil && done {
			drop = true
			delivered++
		} else {
			pending++
		}
		if drop {
			p.mu.Lock()
			delete(p.tombs, t.desk.ID)
			p.mu.Unlock()
		}
	}
	return delivered, pending
}

// Tombstones lists desktops still to be told about the unpairing.
func (p *Phone) Tombstones() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]string, 0, len(p.tombs))
	for id := range p.tombs {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// HandlePairRevoke applies a pair_revoke from a paired desktop: forget it.
func (p *Phone) HandlePairRevoke(env *proto.Envelope) error {
	d := p.Desktop(env.From)
	if d == nil {
		return ErrUnknownDesktop
	}
	if _, err := proto.Open(p.Identity, d.Peer, env, p.now()); err != nil {
		return err
	}
	p.ForgetDesktop(d.ID)
	return nil
}
