package testphone

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"encoding/json"
	"fmt"
	"net"
	"time"

	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/proto"
	"github.com/leros1337/silo/proto/go/sshwire"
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
	// Storage "software": Priv is an ed25519 seed or an ECDSA scalar of Type.
	Storage string `json:"storage,omitempty"`
}

type desktopState struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	KEM       proto.B64 `json:"kem"`
	Sig       proto.B64 `json:"sig"`
	Endpoints []string  `json:"endpoints"`
	Relay     string    `json:"relay"`
	Relays    []string  `json:"relays,omitempty"`
	// Unconfirmed is set for desktops whose pairing was never confirmed
	// (older state files have no field and count as confirmed).
	Unconfirmed bool `json:"unconfirmed,omitempty"`
	// RelayUpdatedAt is the ts of the last applied relay_update (§4.6).
	RelayUpdatedAt int64 `json:"relay_updated_at,omitempty"`
}

type phoneState struct {
	Name     string          `json:"name"`
	APNs     string          `json:"apns"`
	APNsEnv  string          `json:"apns_env"`
	Topic    string          `json:"topic,omitempty"`
	NoGrant  bool            `json:"no_grant,omitempty"`
	Identity *proto.Identity `json:"identity"`
	Keys     []keyState      `json:"keys"`
	Desktops []desktopState  `json:"desktops"`
}

func (p *Phone) MarshalJSON() ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	st := phoneState{Name: p.Name, APNs: p.APNs, APNsEnv: p.APNsEnv, Topic: p.Topic, NoGrant: p.NoGrant, Identity: p.Identity}
	for _, k := range p.Keys {
		if k.soft != nil {
			var priv []byte
			switch s := k.soft.(type) {
			case ed25519.PrivateKey:
				priv = s.Seed()
			case *ecdsa.PrivateKey:
				b, err := s.Bytes()
				if err != nil {
					return nil, err
				}
				priv = b
			}
			typ, _ := sshwire.KeyType(k.Blob())
			st.Keys = append(st.Keys, keyState{Name: k.Name, Policy: k.Policy, Priv: priv, Type: typ, Storage: k.Storage})
			continue
		}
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
			Sig: d.Peer.SigPublic(), Endpoints: d.Endpoints, Relay: d.Relay, Relays: d.Relays, Unconfirmed: !d.Confirmed,
			RelayUpdatedAt: d.relayUpdatedAt})
	}
	return json.Marshal(st)
}

func (p *Phone) UnmarshalJSON(raw []byte) error {
	var st phoneState
	if err := json.Unmarshal(raw, &st); err != nil {
		return err
	}
	q := Phone{Identity: st.Identity, Name: st.Name, APNs: st.APNs, APNsEnv: st.APNsEnv, Topic: st.Topic, NoGrant: st.NoGrant,
		desktops: map[string]*Desktop{}}
	if q.Topic == "" {
		q.Topic = DefaultTopic
	}
	for _, k := range st.Keys {
		if k.Storage == msg.StorageSoftware {
			var signer crypto.Signer
			if k.Type == sshwire.KeyEd25519 {
				if len(k.Priv) != ed25519.SeedSize {
					return fmt.Errorf("testphone: bad ed25519 seed")
				}
				signer = ed25519.NewKeyFromSeed(k.Priv)
			} else if c, ok := softwareCurve(k.Type); ok {
				ek, err := ecdsa.ParseRawPrivateKey(c, k.Priv)
				if err != nil {
					return err
				}
				signer = ek
			} else {
				return fmt.Errorf("testphone: unsupported software key type %q", k.Type)
			}
			q.Keys = append(q.Keys, &Key{Name: k.Name, Policy: k.Policy, Storage: k.Storage, soft: signer})
			continue
		}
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
		q.desktops[peer.ID] = &Desktop{ID: peer.ID, Name: d.Name, Peer: peer, Endpoints: d.Endpoints, Relay: d.Relay,
			Relays: d.Relays, Confirmed: !d.Unconfirmed, relayUpdatedAt: d.RelayUpdatedAt}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.Identity, p.Name, p.APNs, p.APNsEnv, p.Keys, p.desktops = q.Identity, q.Name, q.APNs, q.APNsEnv, q.Keys, q.desktops
	p.Topic, p.NoGrant = q.Topic, q.NoGrant
	return nil
}
