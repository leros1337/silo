package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/leros1337/silo/agent/internal/update"
)

func TestGenkeySignVerify(t *testing.T) {
	var out bytes.Buffer
	if code := run([]string{"genkey"}, nil, &out, &bytes.Buffer{}); code != 0 {
		t.Fatalf("genkey exit %d", code)
	}
	var priv, pub string
	for _, line := range strings.Split(out.String(), "\n") {
		if v, ok := strings.CutPrefix(line, "private: "); ok {
			priv = v
		}
		if v, ok := strings.CutPrefix(line, "public:  "); ok {
			pub = v
		}
	}
	if priv == "" || pub == "" {
		t.Fatalf("genkey output:\n%s", out.String())
	}

	dir := t.TempDir()
	sums := filepath.Join(dir, "checksums.txt")
	_ = os.WriteFile(sums, []byte(strings.Repeat("a", 64)+"  x.tar.gz\n"), 0o644)
	env := func(k string) string {
		if k == "SILO_RELEASE_SIGNING_KEY" {
			return priv
		}
		return ""
	}
	var errb bytes.Buffer
	if code := run([]string{"sign", sums}, env, &bytes.Buffer{}, &errb); code != 0 {
		t.Fatalf("sign exit %d: %s", code, errb.String())
	}
	sig, err := os.ReadFile(sums + ".sig")
	if err != nil {
		t.Fatal(err)
	}
	keys, _ := update.ParsePublicKeys([]string{pub})
	data, _ := os.ReadFile(sums)
	if err := update.VerifySignature(data, sig, keys); err != nil {
		t.Fatalf("agent cannot verify the tool's signature: %v", err)
	}
	if code := run([]string{"verify", "--key", pub, sums}, nil, &bytes.Buffer{}, &errb); code != 0 {
		t.Fatalf("verify exit %d: %s", code, errb.String())
	}
	_ = os.WriteFile(sums, []byte("tampered\n"), 0o644)
	if code := run([]string{"verify", "--key", pub, sums}, nil, &bytes.Buffer{}, &bytes.Buffer{}); code == 0 {
		t.Fatal("tampered file verified")
	}
}

func TestSignNeedsKey(t *testing.T) {
	var errb bytes.Buffer
	if code := run([]string{"sign", "x"}, func(string) string { return "" }, &bytes.Buffer{}, &errb); code == 0 || !strings.Contains(errb.String(), "SILO_RELEASE_SIGNING_KEY") {
		t.Fatalf("%d %s", code, errb.String())
	}
}

// Without --key, verify uses the keys built into silo-agent, so CI fails
// before publishing a release that `silo-agent update` would reject.
func TestVerifyDefaultsToBuiltInKeys(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "checksums.txt")
	_ = os.WriteFile(f, []byte("x\n"), 0o644)
	_ = os.WriteFile(f+".sig", []byte("AAAA\n"), 0o644)
	var errb bytes.Buffer
	if code := run([]string{"verify", f}, nil, &bytes.Buffer{}, &errb); code == 0 {
		t.Fatal("a bogus signature verified against the built-in keys")
	}
}
