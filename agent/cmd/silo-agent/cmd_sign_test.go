package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/leros1337/silo/agent/internal/away"
	"github.com/leros1337/silo/agent/internal/config"
)

// signFixture is a home whose "silo agent" is an in-memory keyring holding
// one phone key, with the user's own (1Password) key outside it.
type signFixture struct {
	home      string
	phonePub  ssh.PublicKey
	ownPub    ssh.PublicKey
	ran       [][]string // fallback / ssh-keygen calls
	agentDown bool
}

func newSignFixture(t *testing.T, isAway bool) *signFixture {
	t.Helper()
	f := &signFixture{home: t.TempDir()}
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ring := agent.NewKeyring()
	if err := ring.Add(agent.AddedKey{PrivateKey: ec, Comment: "github (silo: iPhone)"}); err != nil {
		t.Fatal(err)
	}
	f.phonePub, _ = ssh.NewPublicKey(&ec.PublicKey)
	_, own, _ := ed25519.GenerateKey(rand.Reader)
	f.ownPub, _ = ssh.NewPublicKey(own.Public())

	cfg := config.Defaults()
	cfg.SignFallback = "/fake/op-ssh-sign"
	if err := config.Save(f.home, cfg); err != nil {
		t.Fatal(err)
	}

	od, or, oa := dialAgent, runProgram, awayCheck
	t.Cleanup(func() { dialAgent, runProgram, awayCheck = od, or, oa })
	dialAgent = func(string) (io.ReadWriteCloser, error) {
		if f.agentDown {
			return nil, errors.New("connection refused")
		}
		c1, c2 := net.Pipe()
		go func() { _ = agent.ServeAgent(ring, c2); c2.Close() }()
		return c1, nil
	}
	runProgram = func(prog string, args []string, _ io.Reader, _, _ io.Writer) int {
		f.ran = append(f.ran, append([]string{prog}, args...))
		return 0
	}
	awayCheck = func(string, time.Duration) away.Status {
		if isAway {
			return away.Status{AgentUp: true, Idle: 5 * time.Minute, Away: true}
		}
		return away.Status{AgentUp: true, Idle: time.Second}
	}
	return f
}

// gitSign runs what git runs for a commit signed with signingKey.
func (f *signFixture) gitSign(t *testing.T, signingKey ssh.PublicKey) (code int, buf, stderr string) {
	t.Helper()
	dir := t.TempDir()
	key := filepath.Join(dir, ".git_signing_key_tmp")
	buf = filepath.Join(dir, ".git_signing_buffer_tmp")
	_ = os.WriteFile(key, ssh.MarshalAuthorizedKey(signingKey), 0o600)
	_ = os.WriteFile(buf, []byte("tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\ncommit\n"), 0o600)
	var errb bytes.Buffer
	code = runKeygen(f.home, []string{"-Y", "sign", "-n", "git", "-f", key, "-U", buf}, nil, io.Discard, &errb)
	return code, buf, errb.String()
}

func verifyWithKeygen(t *testing.T, pub ssh.PublicKey, file string) {
	t.Helper()
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen not installed")
	}
	allowed := filepath.Join(t.TempDir(), "allowed")
	_ = os.WriteFile(allowed, []byte("me@x "+string(ssh.MarshalAuthorizedKey(pub))), 0o600)
	// stdin must be a file: Windows' ssh-keygen never sees EOF on a Go pipe.
	in, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, keygen, "-Y", "verify", "-f", allowed, "-I", "me@x", "-n", "git", "-s", file+".sig")
	cmd.Stdin = in
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("signature does not verify: %v\n%s", err, out)
	}
}

func TestSignAtComputerUsesFallback(t *testing.T) {
	f := newSignFixture(t, false)
	code, buf, _ := f.gitSign(t, f.ownPub)
	if code != 0 || len(f.ran) != 1 || f.ran[0][0] != "/fake/op-ssh-sign" {
		t.Fatalf("code %d, ran %v", code, f.ran)
	}
	if !slices.Contains(f.ran[0], buf) || f.ran[0][1] != "-Y" {
		t.Fatalf("fallback must get git's arguments unchanged: %v", f.ran[0])
	}
	if _, err := os.Stat(buf + ".sig"); err == nil {
		t.Fatal("silo signed although the user is at the computer")
	}
}

func TestSignAwayUsesPhone(t *testing.T) {
	f := newSignFixture(t, true)
	code, buf, errs := f.gitSign(t, f.ownPub)
	if code != 0 || len(f.ran) != 0 {
		t.Fatalf("code %d, ran %v, %s", code, f.ran, errs)
	}
	if !strings.Contains(errs, "approve the signature on your phone") {
		t.Fatalf("stderr: %q", errs)
	}
	verifyWithKeygen(t, f.phonePub, buf)
}

func TestSignWithPhoneKeyAlwaysUsesPhone(t *testing.T) {
	f := newSignFixture(t, false)
	code, buf, _ := f.gitSign(t, f.phonePub)
	if code != 0 || len(f.ran) != 0 {
		t.Fatalf("code %d, ran %v", code, f.ran)
	}
	verifyWithKeygen(t, f.phonePub, buf)
}

func TestSignAgentDownUsesFallback(t *testing.T) {
	f := newSignFixture(t, true)
	f.agentDown = true
	if code, _, _ := f.gitSign(t, f.ownPub); code != 0 || len(f.ran) != 1 || f.ran[0][0] != "/fake/op-ssh-sign" {
		t.Fatalf("code %d, ran %v", code, f.ran)
	}
}

func TestVerifyGoesToSSHKeygen(t *testing.T) {
	f := newSignFixture(t, true)
	args := []string{"-Y", "verify", "-n", "git", "-f", "allowed", "-I", "me", "-s", "x.sig"}
	if code := runKeygen(f.home, args, nil, io.Discard, io.Discard); code != 0 {
		t.Fatal(code)
	}
	if len(f.ran) != 1 || filepath.Base(strings.TrimSuffix(f.ran[0][0], ".exe")) != "ssh-keygen" || !slices.Equal(f.ran[0][1:], args) {
		t.Fatalf("ran %v", f.ran)
	}
}

func TestParseSign(t *testing.T) {
	for _, tc := range []struct {
		args []string
		ok   bool
	}{
		{[]string{"-Y", "sign", "-n", "git", "-f", "k", "-U", "buf"}, true},
		{[]string{"-Y", "sign", "-n", "git", "-f", "k", "buf"}, true},
		{[]string{"-Y", "sign", "-f", "k", "-n", "file", "a", "b"}, true},
		{[]string{"-Y", "sign", "-n", "git", "-f", "k", "-"}, true},
		{[]string{"-Y", "sign", "-n", "git", "-f", "k"}, false},                 // no file
		{[]string{"-Y", "sign", "-f", "k", "buf"}, false},                       // no namespace
		{[]string{"-Y", "sign", "-n", "git", "-f", "k", "-O", "x", "b"}, false}, // options we don't know
		{[]string{"-Y", "verify", "-n", "git"}, false},
	} {
		if _, ok := parseSign(tc.args); ok != tc.ok {
			t.Errorf("parseSign(%v) ok = %v, want %v", tc.args, ok, tc.ok)
		}
	}
}

func TestPickSignKey(t *testing.T) {
	keys := []*agent.Key{
		{Format: "ssh-mldsa87", Comment: "pq (silo: iPhone)"},
		{Format: ssh.KeyAlgoECDSA256, Comment: "soft (silo: iPhone, software key)"},
		{Format: ssh.KeyAlgoECDSA256, Comment: "github (silo: iPhone)"},
	}
	if k, err := pickSignKey(keys, ""); err != nil || k.Comment != "github (silo: iPhone)" {
		t.Fatalf("best: %v %v", k, err)
	}
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pub, _ := ssh.NewPublicKey(&ec.PublicKey)
	keys[1].Blob = pub.Marshal()
	if k, err := pickSignKey(keys, "soft"); err != nil || k != keys[1] {
		t.Fatalf("by name: %v %v", k, err)
	}
	if k, err := pickSignKey(keys, ssh.FingerprintSHA256(pub)); err != nil || k != keys[1] {
		t.Fatalf("by fingerprint: %v %v", k, err)
	}
	if _, err := pickSignKey(keys, "nope"); err == nil {
		t.Fatal("unknown sign_key accepted")
	}
	if _, err := pickSignKey(keys[:1], ""); err == nil {
		t.Fatal("ML-DSA-only agent: want an error")
	}
}

func TestSignStatusPrintsGitSetup(t *testing.T) {
	home := t.TempDir()
	fakeAway(t, false)
	code, out, errs := run(t, home, "sign")
	if code != 0 {
		t.Fatalf("%d %s", code, errs)
	}
	for _, want := range []string{"git config --global gpg.ssh.program ", "gpg.format ssh", "signing* key", "SILO_HOME"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in\n%s", want, out)
		}
	}
}
