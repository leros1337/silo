package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestVersion(t *testing.T) {
	var out bytes.Buffer
	if err := run(context.Background(), []string{"-version"}, env(nil), &out, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "relayd") {
		t.Fatalf("version output %q", out.String())
	}
}

func TestCheckValidatesAndRedacts(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "relayd.toml")
	_ = os.WriteFile(cfg, []byte("push = \"direct\"\n[apns]\nkey_id = \"K\"\nteam_id = \"T\"\ntopics = [\"com.x\"]\n"), 0o600)
	var out bytes.Buffer
	e := env(map[string]string{"RELAYD_APNS_KEY": "-----BEGIN PRIVATE KEY-----\nTOPSECRET\n-----END PRIVATE KEY-----"})
	if err := run(context.Background(), []string{"-config", cfg, "-check"}, e, &out, nil); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "TOPSECRET") || !strings.Contains(out.String(), "redacted") {
		t.Fatalf("check output:\n%s", out.String())
	}
	out.Reset()
	if err := run(context.Background(), []string{"-config", cfg, "-check"}, env(nil), &out, nil); err == nil {
		t.Fatal("direct mode without a key passed -check")
	}
}

func TestFlagOverridesListen(t *testing.T) {
	var out bytes.Buffer
	if err := run(context.Background(), []string{"-listen", "127.0.0.1:9999", "-check"}, env(nil), &out, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `listen = "127.0.0.1:9999"`) {
		t.Fatalf("output:\n%s", out.String())
	}
}

func TestServeAndGracefulShutdown(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan string, 1)
	done := make(chan error, 1)
	e := env(map[string]string{"RELAYD_STORAGE_PATH": dir, "RELAYD_LISTEN": "127.0.0.1:0"})
	go func() { done <- run(ctx, nil, e, io.Discard, func(addr string) { ready <- addr }) }()
	var addr string
	select {
	case addr = <-ready:
	case err := <-done:
		t.Fatalf("exited early: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("not ready")
	}
	resp, err := http.Get("http://" + addr + "/v1/health")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(b), `"ok":true`) {
		t.Fatalf("health %d %s", resp.StatusCode, b)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("shutdown: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no graceful shutdown")
	}
	if _, err := os.Stat(filepath.Join(dir, "relayd.db")); err != nil {
		t.Fatalf("database not created: %v", err)
	}
}
