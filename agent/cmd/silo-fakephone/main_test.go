package main

import (
	"bufio"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/leros1337/silo/agent/internal/msg"
	"github.com/leros1337/silo/agent/internal/proto"
	"github.com/leros1337/silo/agent/internal/sshwire"
	"github.com/leros1337/silo/agent/internal/testphone"
)

func TestParseEnvelopeLineAcceptsAllShapes(t *testing.T) {
	a, _ := proto.GenerateIdentity()
	b, _ := proto.GenerateIdentity()
	env, _ := proto.Seal(a, b.Peer(), proto.KindSignRequest, "rid", time.Now(), []byte("{}"))
	bare, _ := json.Marshal(env)
	push, _ := json.Marshal(map[string]any{"token": "t", "env": "development", "envelope": env})
	apns, _ := json.Marshal(map[string]any{"aps": map[string]any{}, "silo": env})
	for name, line := range map[string][]byte{"bare": bare, "push": push, "apns": apns} {
		got, err := parseEnvelopeLine(line)
		if err != nil || got.ID != "rid" {
			t.Fatalf("%s: %v %+v", name, err, got)
		}
	}
	if _, err := parseEnvelopeLine([]byte(`{"foo":1}`)); err == nil {
		t.Fatal("expected error")
	}
}

func TestDecider(t *testing.T) {
	req := msg.SignRequest{Data: sshwire.SSHSIGData("git", "sha512", make([]byte, 64))}
	for mode, want := range map[string]testphone.Decision{"auto": testphone.Approve, "deny": testphone.Deny, "ignore": testphone.Ignore, "error": testphone.Fail} {
		d, err := decider(mode, nil, &strings.Builder{})
		if err != nil || d(req) != want {
			t.Fatalf("%s", mode)
		}
	}
	var out strings.Builder
	ask, _ := decider("ask", bufio.NewReader(strings.NewReader("y\nn\n")), &out)
	if ask(req) != testphone.Approve || ask(req) != testphone.Deny {
		t.Fatal("ask answers")
	}
	if !strings.Contains(out.String(), "git") {
		t.Fatalf("prompt should describe the request: %q", out.String())
	}
	if _, err := decider("bogus", nil, nil); err == nil {
		t.Fatal("bad mode accepted")
	}
}

func TestStateLoadSave(t *testing.T) {
	path := filepath.Join(t.TempDir(), "phone.json")
	p, created, err := loadPhone(path, "Fake")
	if err != nil || !created {
		t.Fatal(err)
	}
	if err := savePhone(path, p); err != nil {
		t.Fatal(err)
	}
	q, created, err := loadPhone(path, "ignored")
	if err != nil || created || q.ID() != p.ID() || q.Name != "Fake" {
		t.Fatalf("%v %v", created, err)
	}
}
