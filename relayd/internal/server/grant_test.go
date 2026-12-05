package server

import (
	"net/http"
	"testing"
	"time"

	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/proto"
	"github.com/leros1337/silo/relayd/internal/store"
)

func mustIdentity(t *testing.T) *proto.Identity {
	t.Helper()
	id, err := proto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestCheckGrant(t *testing.T) {
	phone := mustIdentity(t)
	other := mustIdentity(t)
	desktop := mustIdentity(t).ID()
	st := store.NewMemory()
	now := time.Unix(1_800_000_000, 0)
	if _, err := st.Register(store.Phone{ID: phone.ID(), SigPub: phone.SigPublic(), Token: "aa", Env: "production", Topic: "t", Updated: now}); err != nil {
		t.Fatal(err)
	}
	good, err := msg.SignGrant(phone, desktop, now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	forged, _ := msg.SignGrant(other, desktop, now)
	forged.Phone = phone.ID() // claims to be phone, signed by other
	unregistered, _ := msg.SignGrant(other, desktop, now)
	tampered := good
	tampered.IAT++

	cases := []struct {
		name    string
		desktop string
		phone   string
		g       msg.Grant
		want    int
	}{
		{"valid", desktop, phone.ID(), good, http.StatusOK},
		{"grant for another phone", desktop, other.ID(), good, http.StatusForbidden},
		{"grant for another desktop", mustIdentity(t).ID(), phone.ID(), good, http.StatusForbidden},
		{"forged signature", desktop, phone.ID(), forged, http.StatusForbidden},
		{"tampered iat", desktop, phone.ID(), tampered, http.StatusForbidden},
		{"unregistered phone", desktop, other.ID(), unregistered, http.StatusNotFound},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, herr := checkGrant(st, tc.desktop, tc.phone, tc.g)
			got := http.StatusOK
			if herr != nil {
				got = herr.status
			}
			if got != tc.want {
				t.Fatalf("status %d, want %d (%v)", got, tc.want, herr)
			}
			if got == http.StatusOK && p.Token != "aa" {
				t.Fatalf("phone %+v", p)
			}
		})
	}
}

func TestCheckGrantRevocation(t *testing.T) {
	phone := mustIdentity(t)
	desktop := mustIdentity(t).ID()
	st := store.NewMemory()
	now := time.Unix(1_800_000_000, 0)
	_, _ = st.Register(store.Phone{ID: phone.ID(), SigPub: phone.SigPublic(), Token: "aa", Env: "production", Topic: "t", Updated: now})
	old, _ := msg.SignGrant(phone, desktop, now.Add(-10*time.Second))
	_ = st.Revoke(phone.ID(), desktop, now.Unix(), now)
	if _, herr := checkGrant(st, desktop, phone.ID(), old); herr == nil || herr.status != http.StatusForbidden {
		t.Fatalf("revoked grant accepted: %v", herr)
	}
	// iat == before is still revoked? No: only iat < before is rejected.
	same, _ := msg.SignGrant(phone, desktop, now)
	if _, herr := checkGrant(st, desktop, phone.ID(), same); herr != nil {
		t.Fatalf("grant with iat == before rejected: %v", herr)
	}
	newer, _ := msg.SignGrant(phone, desktop, now.Add(time.Second))
	if _, herr := checkGrant(st, desktop, phone.ID(), newer); herr != nil {
		t.Fatalf("re-pair grant rejected: %v", herr)
	}
	// Revocation of one desktop does not affect another.
	d2 := mustIdentity(t).ID()
	g2, _ := msg.SignGrant(phone, d2, now.Add(-time.Hour))
	if _, herr := checkGrant(st, d2, phone.ID(), g2); herr != nil {
		t.Fatalf("unrelated desktop rejected: %v", herr)
	}
}
