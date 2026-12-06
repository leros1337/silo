package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/leros1337/silo/agent/internal/update"
)

// fakeRelease serves one signed agent release for linux/GOARCH.
func fakeRelease(t *testing.T, ver string, bin []byte) *update.Client {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	v, _ := update.ParseVersion(ver)
	name := update.AssetName(v, "linux", runtime.GOARCH)
	var arc bytes.Buffer
	gz := gzip.NewWriter(&arc)
	tw := tar.NewWriter(gz)
	_ = tw.WriteHeader(&tar.Header{Name: "silo-agent", Mode: 0o755, Size: int64(len(bin)), Typeflag: tar.TypeReg})
	_, _ = tw.Write(bin)
	_ = tw.Close()
	_ = gz.Close()
	sum := sha256.Sum256(arc.Bytes())
	sums := fmt.Sprintf("%s  %s\n", hex.EncodeToString(sum[:]), name)
	files := map[string][]byte{
		name:                arc.Bytes(),
		"checksums.txt":     []byte(sums),
		"checksums.txt.sig": []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(sums)))),
	}
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/repos/o/r/releases" {
			type asset struct {
				Name string `json:"name"`
				URL  string `json:"browser_download_url"`
			}
			var as []asset
			for n := range files {
				as = append(as, asset{n, srv.URL + "/dl/" + n})
			}
			_ = json.NewEncoder(w).Encode([]map[string]any{{"tag_name": "agent/v" + ver, "assets": as}})
			return
		}
		if b, ok := files[strings.TrimPrefix(r.URL.Path, "/dl/")]; ok {
			_, _ = w.Write(b)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	return &update.Client{API: srv.URL + "/repos/o/r", HTTP: srv.Client(), Keys: []ed25519.PublicKey{pub}, UserAgent: "test"}
}

type updateHarness struct {
	exe       string
	restarted int
	checked   string
}

// stubUpdate points the update command at a fake release and a temp binary.
func stubUpdate(t *testing.T, current, latest string) *updateHarness {
	t.Helper()
	h := &updateHarness{exe: filepath.Join(t.TempDir(), "silo-agent")}
	_ = os.WriteFile(h.exe, []byte("old"), 0o755)
	client := fakeRelease(t, latest, []byte("new "+latest))
	oldV, oldC, oldE, oldOS, oldCheck, oldRestart := version, newUpdateClient, updateExecutable, updateGOOS, checkNewBinary, restartAfterUpdate
	t.Cleanup(func() {
		version, newUpdateClient, updateExecutable, updateGOOS, checkNewBinary, restartAfterUpdate = oldV, oldC, oldE, oldOS, oldCheck, oldRestart
	})
	version = current
	newUpdateClient = func(string) (*update.Client, error) { return client, nil }
	updateExecutable = func() (string, error) { return h.exe, nil }
	updateGOOS = "linux"
	checkNewBinary = func(path string, want update.Version) error {
		b, _ := os.ReadFile(path)
		h.checked = string(b)
		if string(b) != "new "+want.String() {
			return errors.New("version mismatch")
		}
		return nil
	}
	restartAfterUpdate = func(context.Context, io.Writer) error { h.restarted++; return nil }
	return h
}

func TestUpdateCheck(t *testing.T) {
	stubUpdate(t, "1.0.0", "1.1.0")
	code, out, errs := run(t, t.TempDir(), "update", "--check")
	if code != 0 || !strings.Contains(out, "1.0.0") || !strings.Contains(out, "1.1.0") || !strings.Contains(out, "available") {
		t.Fatalf("%d %q %q", code, out, errs)
	}
	stubUpdate(t, "1.1.0", "1.1.0")
	if code, out, _ := run(t, t.TempDir(), "update", "--check"); code != 0 || !strings.Contains(out, "up to date") {
		t.Fatalf("%d %q", code, out)
	}
}

func TestUpdateReplacesBinaryAndRestarts(t *testing.T) {
	h := stubUpdate(t, "1.0.0", "1.1.0")
	code, out, errs := run(t, t.TempDir(), "update", "--yes")
	if code != 0 {
		t.Fatalf("%d %q %q", code, out, errs)
	}
	if b, _ := os.ReadFile(h.exe); string(b) != "new 1.1.0" || h.checked != "new 1.1.0" || h.restarted != 1 {
		t.Fatalf("exe=%q checked=%q restarted=%d", b, h.checked, h.restarted)
	}
	if !strings.Contains(out, "1.1.0") {
		t.Fatal(out)
	}
}

func TestUpdateNoRestart(t *testing.T) {
	h := stubUpdate(t, "1.0.0", "1.1.0")
	if code, _, errs := run(t, t.TempDir(), "update", "--yes", "--no-restart"); code != 0 || h.restarted != 0 {
		t.Fatalf("%d %s restarted=%d", code, errs, h.restarted)
	}
}

func TestUpdateRefusals(t *testing.T) {
	t.Run("already current", func(t *testing.T) {
		h := stubUpdate(t, "1.1.0", "1.1.0")
		if code, out, _ := run(t, t.TempDir(), "update", "--yes"); code != 0 || !strings.Contains(out, "up to date") {
			t.Fatalf("%d %q", code, out)
		}
		if b, _ := os.ReadFile(h.exe); string(b) != "old" {
			t.Fatal("replaced")
		}
	})
	t.Run("downgrade needs --force", func(t *testing.T) {
		h := stubUpdate(t, "2.0.0", "1.1.0")
		if code, _, errs := run(t, t.TempDir(), "update", "--yes", "--version", "1.1.0"); code == 0 || !strings.Contains(errs, "--force") {
			t.Fatalf("%d %q", code, errs)
		}
		if code, _, errs := run(t, t.TempDir(), "update", "--yes", "--version", "1.1.0", "--force"); code != 0 {
			t.Fatalf("forced downgrade: %d %q", code, errs)
		}
		if b, _ := os.ReadFile(h.exe); string(b) != "new 1.1.0" {
			t.Fatal("not replaced")
		}
	})
	t.Run("development build needs --force", func(t *testing.T) {
		stubUpdate(t, "dev", "1.1.0")
		if code, _, errs := run(t, t.TempDir(), "update", "--yes"); code == 0 || !strings.Contains(errs, "--force") {
			t.Fatalf("%d %q", code, errs)
		}
	})
	t.Run("non-interactive without --yes", func(t *testing.T) {
		h := stubUpdate(t, "1.0.0", "1.1.0")
		if code, _, errs := run(t, t.TempDir(), "update"); code == 0 || !strings.Contains(errs, "--yes") {
			t.Fatalf("%d %q", code, errs)
		}
		if b, _ := os.ReadFile(h.exe); string(b) != "old" {
			t.Fatal("replaced")
		}
	})
	t.Run("package-managed binary", func(t *testing.T) {
		h := stubUpdate(t, "1.0.0", "1.1.0")
		updateExecutable = func() (string, error) {
			return "/home/linuxbrew/.linuxbrew/Cellar/silo-agent/1.0.0/bin/silo-agent", nil
		}
		if code, _, errs := run(t, t.TempDir(), "update", "--yes"); code == 0 || !strings.Contains(errs, "brew upgrade") {
			t.Fatalf("%d %q", code, errs)
		}
		_ = h
	})
	t.Run("macOS and Windows point at their package manager", func(t *testing.T) {
		stubUpdate(t, "1.0.0", "1.1.0")
		for goos, hint := range map[string]string{"darwin": "brew upgrade", "windows": "winget upgrade"} {
			updateGOOS = goos
			if code, _, errs := run(t, t.TempDir(), "update", "--yes"); code == 0 || !strings.Contains(errs, hint) {
				t.Fatalf("%s: %d %q", goos, code, errs)
			}
		}
	})
}
