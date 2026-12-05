package testphone

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"encoding/json"
	"net"
	"time"

	"github.com/leros1337/silo/agent/internal/proto"
	"github.com/leros1337/silo/agent/internal/sshwire"
)

type dialer struct{ timeout time.Duration }

func (d *dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return (&net.Dialer{Timeout: d.timeout}).DialContext(ctx, network, addr)
}

// Persisted phone state (dev tool only: private keys in plain JSON).

type keyState struct {
	Name   string    `json:"name"`
	Policy string    `json:"policy"`
	Priv   proto.B64 `json:"priv"` // P-256 scalar, or ML-DSA-87 seed
	Type   string    `json:"type,omitempty"`
}

type desktopState struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	KEM       proto.B64 `json:"kem"`
	Sig       proto.B64 `json:"sig"`
	Endpoints []string  `json:"endpoints"`
	Relay     string    `json:"relay"`
}

type phoneState struct {
	Name     string          `json:"name"`
	APNs     string          `json:"apns"`
	APNsEnv  string          `json:"apns_env"`
	Identity *proto.Identity `json:"identity"`
	Keys     []keyState      `json:"keys"`
	Desktops []desktopState  `json:"desktops"`
}

func (p *Phone) MarshalJSON() ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	st := phoneState{Name: p.Name, APNs: p.APNs, APNsEnv: p.APNsEnv, Identity: p.Identity}
	for _, k := range p.Keys {
		if k.ml != nil {
			st.Keys = append(st.Keys, keyState{Name: k.Name, Policy: k.Policy, Priv: k.ml.Bytes(), Type: sshwire.MLDSA87Algorithm})
			continue
		}
		priv, err := k.priv.Bytes()
		if err != nil {
			return nil, err
		}
		st.Keys = append(st.Keys, keyState{Name: k.Name, Policy: k.Policy, Priv: priv})
	}
	for _, d := range p.desktops {
		st.Desktops = append(st.Desktops, desktopState{ID: d.ID, Name: d.Name, KEM: d.Peer.KEMPublic(),
			Sig: d.Peer.SigPublic(), Endpoints: d.Endpoints, Relay: d.Relay})
	}
	return json.Marshal(st)
}

func (p *Phone) UnmarshalJSON(raw []byte) error {
	var st phoneState
	if err := json.Unmarshal(raw, &st); err != nil {
		return err
	}
	q := Phone{Identity: st.Identity, Name: st.Name, APNs: st.APNs, APNsEnv: st.APNsEnv, desktops: map[string]*Desktop{}}
	for _, k := range st.Keys {
		if k.Type == sshwire.MLDSA87Algorithm {
			ml, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), k.Priv)
			if err != nil {
				return err
			}
			q.Keys = append(q.Keys, &Key{Name: k.Name, Policy: k.Policy, ml: ml})
			continue
		}
		priv, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), k.Priv)
		if err != nil {
			return err
		}
		q.Keys = append(q.Keys, &Key{Name: k.Name, Policy: k.Policy, priv: priv})
	}
	for _, d := range st.Desktops {
		peer, err := proto.NewPeer(d.KEM, d.Sig)
		if err != nil {
			return err
		}
		q.desktops[peer.ID] = &Desktop{ID: peer.ID, Name: d.Name, Peer: peer, Endpoints: d.Endpoints, Relay: d.Relay}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.Identity, p.Name, p.APNs, p.APNsEnv, p.Keys, p.desktops = q.Identity, q.Name, q.APNs, q.APNsEnv, q.Keys, q.desktops
	return nil
}
