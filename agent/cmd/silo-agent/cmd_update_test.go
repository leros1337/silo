package main

import (
	"archive/tar"
	"archive/zip"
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
	"time"

	"github.com/leros1337/silo/agent/internal/service"
	"github.com/leros1337/silo/agent/internal/update"
)

// releaseArchive builds the release archive for goos: a .tar.gz with
// silo-agent, or a .zip with silo-agent.exe and silo-agentw.exe.
func releaseArchive(t *testing.T, goos, ver string) []byte {
	t.Helper()
	var arc bytes.Buffer
	if goos == "windows" {
		zw := zip.NewWriter(&arc)
		for name, body := range map[string]string{"LICENSE": "MIT", "silo-agent.exe": "new " + ver, "silo-agentw.exe": "gui " + ver} {
			w, _ := zw.Create(name)
			_, _ = w.Write([]byte(body))
		}
		_ = zw.Close()
		return arc.Bytes()
	}
	gz := gzip.NewWriter(&arc)
	tw := tar.NewWriter(gz)
	add := func(name, body string) {
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg})
		_, _ = tw.Write([]byte(body))
	}
	add("silo-agent", "new "+ver)
	if goos == "darwin" {
		add(update.AppBundle+"/Contents/MacOS/silo-notify", "helper "+ver)
	}
	_ = tw.Close()
	_ = gz.Close()
	return arc.Bytes()
}

// fakeRelease serves one signed agent release for goos/GOARCH.
func fakeRelease(t *testing.T, goos, ver string) (*update.Client, *int) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	v, _ := update.ParseVersion(ver)
	name := update.AssetName(v, goos, runtime.GOARCH)
	arc := releaseArchive(t, goos, ver)
	sum := sha256.Sum256(arc)
	sums := fmt.Sprintf("%s  %s\n", hex.EncodeToString(sum[:]), name)
	files := map[string][]byte{
		name:                arc,
		"checksums.txt":     []byte(sums),
		"checksums.txt.sig": []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(sums)))),
	}
	downloads := new(int)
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
			_ = json.NewEncoder(w).Encode([]map[string]any{{"tag_name": "agent/v" + ver, "prerelease": v.Prerelease(), "assets": as}})
			return
		}
		if b, ok := files[strings.TrimPrefix(r.URL.Path, "/dl/")]; ok {
			*downloads++
			_, _ = w.Write(b)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	return &update.Client{API: srv.URL + "/repos/o/r", HTTP: srv.Client(), Keys: []ed25519.PublicKey{pub}, UserAgent: "test"}, downloads
}

// fakeService is a login service (launchd / Run value / systemd unit).
type fakeService struct {
	installed bool
	restarts  int
	err       error
}

func (f *fakeService) Install(context.Context, io.Writer) error   { return nil }
func (f *fakeService) Uninstall(context.Context, io.Writer) error { return nil }
func (f *fakeService) Status(context.Context, io.Writer) error    { return nil }
func (f *fakeService) Installed() bool                            { return f.installed }
func (f *fakeService) Restart(_ context.Context, out io.Writer) error {
	f.restarts++
	fmt.Fprintln(out, "restarted (fake)")
	return f.err
}

type pmCall struct {
	name string
	args []string
}

type updateHarness struct {
	exe       string
	oldDir    string
	svc       *fakeService
	checked   string
	pm        []pmCall
	pmErr     error
	pmEffect  func() // what the package manager does to the files
	downloads *int
}

func (h *updateHarness) read(name string) string {
	b, err := os.ReadFile(filepath.Join(filepath.Dir(h.exe), name))
	if err != nil {
		return "<" + err.Error() + ">"
	}
	return string(b)
}

// stubUpdate points the update command at a fake release for linux and a
// temp binary.
func stubUpdate(t *testing.T, current, latest string) *updateHarness {
	return stubUpdateOS(t, "linux", current, latest)
}

// stubUpdateOS is stubUpdate for goos: on Windows the install folder holds
// silo-agent.exe and silo-agentw.exe.
func stubUpdateOS(t *testing.T, goos, current, latest string) *updateHarness {
	t.Helper()
	name := "silo-agent"
	if goos == "windows" {
		name = "silo-agent.exe"
	}
	h := &updateHarness{exe: filepath.Join(t.TempDir(), name), oldDir: filepath.Join(t.TempDir(), "old"), svc: &fakeService{installed: true}}
	_ = os.WriteFile(h.exe, []byte("old"), 0o755)
	if goos == "windows" {
		_ = os.WriteFile(filepath.Join(filepath.Dir(h.exe), "silo-agentw.exe"), []byte("old gui"), 0o755)
	}
	client, downloads := fakeRelease(t, goos, latest)
	h.downloads = downloads
	oldV, oldC, oldE, oldOS, oldCheck, oldRestart := version, newUpdateClient, updateExecutable, updateGOOS, checkNewBinary, restartAfterUpdate
	oldSvc, oldPM, oldLook, oldOld, oldTTY, oldStdin := updateServiceManager, runPackageManager, lookPath, updateOldDir, stdinIsTTY, stdinReader
	t.Cleanup(func() {
		version, newUpdateClient, updateExecutable, updateGOOS, checkNewBinary, restartAfterUpdate = oldV, oldC, oldE, oldOS, oldCheck, oldRestart
		updateServiceManager, runPackageManager, lookPath, updateOldDir, stdinIsTTY, stdinReader = oldSvc, oldPM, oldLook, oldOld, oldTTY, oldStdin
	})
	version = current
	newUpdateClient = func(string) (*update.Client, error) { return client, nil }
	updateExecutable = func() (string, error) { return h.exe, nil }
	updateGOOS = goos
	checkNewBinary = func(path string, want update.Version) error {
		b, _ := os.ReadFile(path)
		h.checked = string(b)
		if string(b) != "new "+want.String() {
			return errors.New("version mismatch")
		}
		return nil
	}
	updateServiceManager = func(*env, string) (service.Manager, error) { return h.svc, nil }
	runPackageManager = func(_ context.Context, _ *env, name string, args ...string) error {
		h.pm = append(h.pm, pmCall{name, args})
		if h.pmEffect != nil {
			h.pmEffect()
		}
		return h.pmErr
	}
	lookPath = func(name string) (string, error) { return "/fake/bin/" + name, nil }
	updateOldDir = func() string { return h.oldDir }
	stdinIsTTY = func() bool { return false }
	return h
}

// interactive makes stdin a terminal that answers answer.
func interactive(answer string) {
	stdinIsTTY = func() bool { return true }
	stdinReader = strings.NewReader(answer + "\n")
}

func TestUpdateCheck(t *testing.T) {
	stubUpdate(t, "1.0.0", "1.1.0")
	code, out, errs := run(t, t.TempDir(), "update", "--check")
	if code != 0 || !strings.Contains(out, "1.0.0") || !strings.Contains(out, "1.1.0") || !strings.Contains(out, "run `silo-agent update`") {
		t.Fatalf("%d %q %q", code, out, errs)
	}
	stubUpdate(t, "1.1.0", "1.1.0")
	if code, out, _ := run(t, t.TempDir(), "update", "--check"); code != 0 || !strings.Contains(out, "up to date") {
		t.Fatalf("%d %q", code, out)
	}
	// Every OS and install type now updates itself.
	for _, goos := range []string{"darwin", "windows"} {
		h := stubUpdateOS(t, goos, "1.0.0", "1.1.0")
		if code, out, _ := run(t, t.TempDir(), "update", "--check"); code != 0 || !strings.Contains(out, "run `silo-agent update`") {
			t.Fatalf("%s: %d %q", goos, code, out)
		}
		if len(h.pm) != 0 || *h.downloads != 0 || h.read(filepath.Base(h.exe)) != "old" {
			t.Fatalf("%s: --check changed something", goos)
		}
	}
	h := stubUpdate(t, "1.0.0", "1.1.0")
	h.exe = "/nix/store/abc-silo-agent-1.0.0/bin/silo-agent"
	if code, out, _ := run(t, t.TempDir(), "update", "--check"); code != 0 || !strings.Contains(out, "Nix") {
		t.Fatalf("nix: %d %q", code, out)
	}
}

func TestUpdateReplacesBinaryAndRestarts(t *testing.T) {
	for _, goos := range []string{"linux", "darwin"} {
		t.Run(goos, func(t *testing.T) {
			h := stubUpdateOS(t, goos, "1.0.0", "1.1.0")
			code, out, errs := run(t, t.TempDir(), "update", "--yes")
			if code != 0 {
				t.Fatalf("%d %q %q", code, out, errs)
			}
			if b, _ := os.ReadFile(h.exe); string(b) != "new 1.1.0" || h.checked != "new 1.1.0" || h.svc.restarts != 1 {
				t.Fatalf("exe=%q checked=%q restarted=%d", b, h.checked, h.svc.restarts)
			}
			if !strings.Contains(out, "1.1.0") || len(h.pm) != 0 {
				t.Fatal(out, h.pm)
			}
			want := 1
			if goos == "darwin" {
				want = 2
				helper := filepath.Join(filepath.Dir(h.exe), update.AppBundle, "Contents", "MacOS", "silo-notify")
				if b, _ := os.ReadFile(helper); string(b) != "helper 1.1.0" {
					t.Fatalf("helper %q", b)
				}
			}
			if ents, _ := os.ReadDir(filepath.Dir(h.exe)); len(ents) != want {
				t.Fatalf("leftover files: %v", ents)
			}
		})
	}
}

func TestUpdateWithoutLoginService(t *testing.T) {
	for _, goos := range []string{"linux", "darwin", "windows"} {
		h := stubUpdateOS(t, goos, "1.0.0", "1.1.0")
		h.svc.installed = false
		code, out, errs := run(t, t.TempDir(), "update", "--yes")
		if code != 0 || h.svc.restarts != 0 || !strings.Contains(out, "silo-agent start") {
			t.Fatalf("%s: %d %q %q restarts=%d", goos, code, out, errs, h.svc.restarts)
		}
	}
}

func TestUpdateRestartFailureIsAWarning(t *testing.T) {
	h := stubUpdateOS(t, "darwin", "1.0.0", "1.1.0")
	h.svc.err = errors.New("launchctl kickstart: boom")
	code, out, errs := run(t, t.TempDir(), "update", "--yes")
	if code != 0 || !strings.Contains(errs, "boom") || !strings.Contains(out, "Restart the agent yourself") {
		t.Fatalf("%d %q %q", code, out, errs)
	}
}

func TestUpdateNoRestart(t *testing.T) {
	for _, goos := range []string{"linux", "darwin", "windows"} {
		h := stubUpdateOS(t, goos, "1.0.0", "1.1.0")
		code, out, errs := run(t, t.TempDir(), "update", "--yes", "--no-restart")
		if code != 0 || h.svc.restarts != 0 || !strings.Contains(out, "silo-agent restart") {
			t.Fatalf("%s: %d %q %q restarted=%d", goos, code, out, errs, h.svc.restarts)
		}
		if h.read(filepath.Base(h.exe)) != "new 1.1.0" {
			t.Fatalf("%s: not replaced", goos)
		}
	}
	// Package managers too.
	h := stubBrew(t)
	if code, _, errs := run(t, t.TempDir(), "update", "--yes", "--no-restart"); code != 0 || len(h.pm) != 1 || h.svc.restarts != 0 {
		t.Fatalf("brew: %d %q pm=%v restarts=%d", code, errs, h.pm, h.svc.restarts)
	}
	h = stubWinget(t)
	if code, _, errs := run(t, t.TempDir(), "update", "--yes", "--no-restart"); code != 0 || len(h.pm) != 1 || h.svc.restarts != 0 {
		t.Fatalf("winget: %d %q pm=%v restarts=%d", code, errs, h.pm, h.svc.restarts)
	}
}

func TestUpdateWindowsZip(t *testing.T) {
	h := stubUpdateOS(t, "windows", "1.0.0", "1.1.0")
	dir := filepath.Dir(h.exe)
	// Leftovers of an earlier update are removed first.
	_ = os.WriteFile(filepath.Join(dir, "silo-agentw.exe.0badf00d.old"), []byte("ancient"), 0o755)
	_ = os.MkdirAll(h.oldDir, 0o700)
	_ = os.WriteFile(filepath.Join(h.oldDir, "silo-agent.exe.old"), []byte("ancient"), 0o755)

	code, out, errs := run(t, t.TempDir(), "update", "--yes")
	if code != 0 {
		t.Fatalf("%d %q %q", code, out, errs)
	}
	if h.read("silo-agent.exe") != "new 1.1.0" || h.read("silo-agentw.exe") != "gui 1.1.0" || h.checked != "new 1.1.0" {
		t.Fatalf("console=%q gui=%q checked=%q", h.read("silo-agent.exe"), h.read("silo-agentw.exe"), h.checked)
	}
	// The running images were renamed, not deleted; the restart released
	// them, so they are gone too.
	ents, _ := os.ReadDir(dir)
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	if strings.Join(names, ",") != "silo-agent.exe,silo-agentw.exe" {
		t.Fatalf("files after update: %v", names)
	}
	if ents, _ := os.ReadDir(h.oldDir); len(ents) != 0 {
		t.Fatalf("old dir not cleaned: %v", ents)
	}
	if h.svc.restarts != 1 || len(h.pm) != 0 {
		t.Fatalf("restarts=%d pm=%v", h.svc.restarts, h.pm)
	}
}

func TestUpdateWindowsZipFailedCheckKeepsBoth(t *testing.T) {
	h := stubUpdateOS(t, "windows", "1.0.0", "1.1.0")
	checkNewBinary = func(string, update.Version) error { return errors.New("not a windows binary") }
	if code, _, errs := run(t, t.TempDir(), "update", "--yes"); code == 0 || !strings.Contains(errs, "not a windows binary") {
		t.Fatalf("%d %q", code, errs)
	}
	if h.read("silo-agent.exe") != "old" || h.read("silo-agentw.exe") != "old gui" || h.svc.restarts != 0 {
		t.Fatalf("%q %q %d", h.read("silo-agent.exe"), h.read("silo-agentw.exe"), h.svc.restarts)
	}
}

func TestUpdateWindowsRefusesUnknownName(t *testing.T) {
	h := stubUpdateOS(t, "windows", "1.0.0", "1.1.0")
	renamed := filepath.Join(filepath.Dir(h.exe), "ssh-agent-silo.exe")
	_ = os.Rename(h.exe, renamed)
	h.exe = renamed
	if code, _, errs := run(t, t.TempDir(), "update", "--yes"); code == 0 || !strings.Contains(errs, "silo-agent.exe") {
		t.Fatalf("%d %q", code, errs)
	}
}

// stubBrew is a macOS Homebrew install: the opt symlink resolves into the
// Cellar, as service.ResolveExecutable reports it.
func stubBrew(t *testing.T) *updateHarness {
	t.Helper()
	h := stubUpdateOS(t, "darwin", "1.0.0", "1.1.0")
	prefix := t.TempDir()
	keg := filepath.Join(prefix, "Cellar", "silo-agent", "1.0.0")
	_ = os.MkdirAll(filepath.Join(keg, "bin"), 0o755)
	_ = os.WriteFile(filepath.Join(keg, "bin", "silo-agent"), []byte("old"), 0o755)
	_ = os.MkdirAll(filepath.Join(prefix, "opt"), 0o755)
	if err := os.Symlink(keg, filepath.Join(prefix, "opt", "silo-agent")); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	h.exe = filepath.Join(prefix, "opt", "silo-agent", "bin", "silo-agent")
	h.pmEffect = func() { _ = os.WriteFile(filepath.Join(keg, "bin", "silo-agent"), []byte("new 1.1.0"), 0o755) }
	return h
}

func TestUpdateHomebrew(t *testing.T) {
	h := stubBrew(t)
	code, out, errs := run(t, t.TempDir(), "update", "--yes")
	if code != 0 {
		t.Fatalf("%d %q %q", code, out, errs)
	}
	if len(h.pm) != 1 || h.pm[0].name != "/fake/bin/brew" || strings.Join(h.pm[0].args, " ") != "upgrade leros1337/tap/silo-agent" {
		t.Fatalf("ran %+v", h.pm)
	}
	if *h.downloads != 0 {
		t.Fatal("downloaded the release although Homebrew does the update")
	}
	if h.svc.restarts != 1 || h.checked != "new 1.1.0" {
		t.Fatalf("restarts=%d checked=%q", h.svc.restarts, h.checked)
	}
}

func TestUpdateHomebrewConfirmation(t *testing.T) {
	h := stubBrew(t)
	if code, _, errs := run(t, t.TempDir(), "update"); code == 0 || !strings.Contains(errs, "--yes") || len(h.pm) != 0 {
		t.Fatalf("no tty: %d %q %v", code, errs, h.pm)
	}
	interactive("n")
	if code, out, errs := run(t, t.TempDir(), "update"); code == 0 || !strings.Contains(errs, "cancelled") || len(h.pm) != 0 || !strings.Contains(out, "brew upgrade leros1337/tap/silo-agent") {
		t.Fatalf("declined: %d %q %q %v", code, out, errs, h.pm)
	}
	interactive("y")
	if code, _, errs := run(t, t.TempDir(), "update"); code != 0 || len(h.pm) != 1 || h.svc.restarts != 1 {
		t.Fatalf("accepted: %d %q %v", code, errs, h.pm)
	}
}

func TestUpdateHomebrewFailure(t *testing.T) {
	h := stubBrew(t)
	h.pmErr = errors.New("exit status 1")
	if code, _, errs := run(t, t.TempDir(), "update", "--yes"); code == 0 || !strings.Contains(errs, "brew upgrade") || h.svc.restarts != 0 {
		t.Fatalf("%d %q restarts=%d", code, errs, h.svc.restarts)
	}
}

func TestUpdateHomebrewTapBehind(t *testing.T) {
	h := stubBrew(t)
	h.pmEffect = nil // brew: "already installed"
	code, out, errs := run(t, t.TempDir(), "update", "--yes")
	if code != 0 || !strings.Contains(errs, "brew update") {
		t.Fatalf("%d %q %q", code, out, errs)
	}
}

func TestUpdateHomebrewRefusesVersionPins(t *testing.T) {
	h := stubBrew(t)
	if code, _, errs := run(t, t.TempDir(), "update", "--yes", "--version", "1.1.0"); code == 0 || !strings.Contains(errs, "Homebrew") || len(h.pm) != 0 {
		t.Fatalf("%d %q", code, errs)
	}
}

func TestUpdatePackageManagersRefusePrereleases(t *testing.T) {
	for _, stub := range []func(*testing.T) *updateHarness{stubBrew, stubWinget} {
		h := stub(t)
		client, _ := fakeRelease(t, updateGOOS, "1.2.0-rc.1")
		newUpdateClient = func(string) (*update.Client, error) { return client, nil }
		if code, _, errs := run(t, t.TempDir(), "update", "--yes", "--pre"); code == 0 || !strings.Contains(errs, "prerelease") || len(h.pm) != 0 {
			t.Fatalf("%s: %d %q", updateGOOS, code, errs)
		}
	}
}

func TestFindBrew(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Homebrew does not exist on Windows (and files carry no exec bits)")
	}
	stubUpdateOS(t, "darwin", "1.0.0", "1.1.0")
	lookPath = func(string) (string, error) { return "", errors.New("not found") }
	prefix := t.TempDir()
	exe := filepath.Join(prefix, "Cellar", "silo-agent", "1.0.0", "bin", "silo-agent")
	_ = os.MkdirAll(filepath.Join(prefix, "bin"), 0o755)
	_ = os.WriteFile(filepath.Join(prefix, "bin", "brew"), []byte("#!/bin/sh\n"), 0o755)
	if got, err := findBrew(exe); err != nil || got != filepath.Join(prefix, "bin", "brew") {
		t.Fatalf("from the keg prefix: %q %v", got, err)
	}
	lookPath = func(string) (string, error) { return "/somewhere/brew", nil }
	if got, _ := findBrew(exe); got != "/somewhere/brew" {
		t.Fatalf("PATH first: %q", got)
	}
}

// stubWinget is a winget portable install: both binaries in the package
// folder; the fake winget writes the new ones where they were.
func stubWinget(t *testing.T) *updateHarness {
	t.Helper()
	h := stubUpdateOS(t, "windows", "1.0.0", "1.1.0")
	pkg := filepath.Join(t.TempDir(), "Microsoft", "WinGet", "Packages", "leros1337.SiloAgent_Microsoft.Winget.Source_8wekyb3d8bbwe")
	_ = os.MkdirAll(pkg, 0o755)
	_ = os.WriteFile(filepath.Join(pkg, "silo-agent.exe"), []byte("old"), 0o755)
	_ = os.WriteFile(filepath.Join(pkg, "silo-agentw.exe"), []byte("old gui"), 0o755)
	h.exe = filepath.Join(pkg, "silo-agent.exe")
	h.pmEffect = func() {
		// winget fails if it has to delete a running .exe; the updater must
		// have moved both out of the package folder.
		for _, n := range []string{"silo-agent.exe", "silo-agentw.exe"} {
			if _, err := os.Stat(filepath.Join(pkg, n)); err == nil {
				t.Errorf("%s still in the package folder while winget runs", n)
			}
		}
		_ = os.WriteFile(filepath.Join(pkg, "silo-agent.exe"), []byte("new 1.1.0"), 0o755)
		_ = os.WriteFile(filepath.Join(pkg, "silo-agentw.exe"), []byte("gui 1.1.0"), 0o755)
	}
	return h
}

func TestUpdateWinget(t *testing.T) {
	h := stubWinget(t)
	code, out, errs := run(t, t.TempDir(), "update", "--yes")
	if code != 0 {
		t.Fatalf("%d %q %q", code, out, errs)
	}
	want := "upgrade --id leros1337.SiloAgent --exact --accept-source-agreements --accept-package-agreements --disable-interactivity"
	if len(h.pm) != 1 || h.pm[0].name != "/fake/bin/winget" || strings.Join(h.pm[0].args, " ") != want {
		t.Fatalf("ran %+v", h.pm)
	}
	if h.read("silo-agent.exe") != "new 1.1.0" || h.read("silo-agentw.exe") != "gui 1.1.0" || h.svc.restarts != 1 || *h.downloads != 0 {
		t.Fatalf("%q %q restarts=%d downloads=%d", h.read("silo-agent.exe"), h.read("silo-agentw.exe"), h.svc.restarts, *h.downloads)
	}
	if ents, _ := os.ReadDir(h.oldDir); len(ents) != 0 {
		t.Fatalf("moved-aside files not cleaned after the restart: %v", ents)
	}
}

func TestUpdateWingetInteractive(t *testing.T) {
	h := stubWinget(t)
	interactive("y")
	if code, out, errs := run(t, t.TempDir(), "update"); code != 0 || len(h.pm) != 1 || !strings.Contains(out, "winget upgrade") {
		t.Fatalf("%d %q %q", code, out, errs)
	}
	// Without --yes winget may ask about source agreements itself.
	if got := strings.Join(h.pm[0].args, " "); got != "upgrade --id leros1337.SiloAgent --exact" {
		t.Fatal(got)
	}
}

func TestUpdateWingetPinnedVersion(t *testing.T) {
	h := stubWinget(t)
	if code, _, errs := run(t, t.TempDir(), "update", "--yes", "--version", "1.1.0"); code != 0 || len(h.pm) != 1 ||
		!strings.Contains(strings.Join(h.pm[0].args, " "), "--version 1.1.0") {
		t.Fatalf("%d %q %+v", code, errs, h.pm)
	}
	h = stubWinget(t)
	version = "2.0.0"
	if code, _, errs := run(t, t.TempDir(), "update", "--yes", "--version", "1.1.0", "--force"); code == 0 || !strings.Contains(errs, "downgrade") || len(h.pm) != 0 {
		t.Fatalf("downgrade: %d %q", code, errs)
	}
}

func TestUpdateWingetFailureRestores(t *testing.T) {
	h := stubWinget(t)
	h.pmEffect = nil
	h.pmErr = errors.New("exit status 0x8a15002b")
	if code, _, errs := run(t, t.TempDir(), "update", "--yes"); code == 0 || !strings.Contains(errs, "winget") || h.svc.restarts != 0 {
		t.Fatalf("%d %q restarts=%d", code, errs, h.svc.restarts)
	}
	if h.read("silo-agent.exe") != "old" || h.read("silo-agentw.exe") != "old gui" {
		t.Fatalf("not restored: %q %q", h.read("silo-agent.exe"), h.read("silo-agentw.exe"))
	}
}

func TestUpdateWingetInstalledNothing(t *testing.T) {
	h := stubWinget(t)
	h.pmEffect = nil // exit 0, no files
	if code, _, errs := run(t, t.TempDir(), "update", "--yes"); code == 0 || !strings.Contains(errs, "did not install") || h.svc.restarts != 0 {
		t.Fatalf("%d %q", code, errs)
	}
	if h.read("silo-agent.exe") != "old" || h.read("silo-agentw.exe") != "old gui" {
		t.Fatal("not restored")
	}
}

func TestRemoveOldBinariesAtStart(t *testing.T) {
	h := stubUpdateOS(t, "windows", "1.0.0", "1.1.0")
	dir := filepath.Dir(h.exe)
	_ = os.WriteFile(filepath.Join(dir, "silo-agent.exe.old"), []byte("x"), 0o755)
	_ = os.MkdirAll(h.oldDir, 0o700)
	_ = os.WriteFile(filepath.Join(h.oldDir, "silo-agentw.exe.old"), []byte("x"), 0o755)
	removeOldBinaries(oldBinaryDirs(h.exe)...)
	if _, err := os.Stat(filepath.Join(dir, "silo-agent.exe.old")); err == nil {
		t.Fatal("old binary next to the exe kept")
	}
	if ents, _ := os.ReadDir(h.oldDir); len(ents) != 0 {
		t.Fatal("old dir kept")
	}
	if h.read("silo-agent.exe") != "old" {
		t.Fatal("removed the live binary")
	}
	updateGOOS = "linux"
	if dirs := oldBinaryDirs(h.exe); len(dirs) != 0 {
		t.Fatalf("nothing to clean outside Windows, got %v", dirs)
	}
}

func TestUpdateRefusals(t *testing.T) {
	t.Run("already current", func(t *testing.T) {
		for _, goos := range []string{"linux", "darwin", "windows"} {
			h := stubUpdateOS(t, goos, "1.1.0", "1.1.0")
			if code, out, _ := run(t, t.TempDir(), "update", "--yes"); code != 0 || !strings.Contains(out, "up to date") {
				t.Fatalf("%s: %d %q", goos, code, out)
			}
			if h.read(filepath.Base(h.exe)) != "old" || h.svc.restarts != 0 {
				t.Fatalf("%s: replaced", goos)
			}
		}
		h := stubBrew(t)
		version = "1.1.0"
		if code, out, _ := run(t, t.TempDir(), "update", "--yes"); code != 0 || !strings.Contains(out, "up to date") || len(h.pm) != 0 {
			t.Fatalf("brew: %d %q", code, out)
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
		h := stubBrew(t)
		version = "dev"
		if code, _, errs := run(t, t.TempDir(), "update", "--yes"); code == 0 || !strings.Contains(errs, "--force") || len(h.pm) != 0 {
			t.Fatalf("brew: %d %q", code, errs)
		}
	})
	t.Run("non-interactive without --yes", func(t *testing.T) {
		for _, goos := range []string{"linux", "darwin", "windows"} {
			h := stubUpdateOS(t, goos, "1.0.0", "1.1.0")
			if code, _, errs := run(t, t.TempDir(), "update"); code == 0 || !strings.Contains(errs, "--yes") {
				t.Fatalf("%s: %d %q", goos, code, errs)
			}
			if h.read(filepath.Base(h.exe)) != "old" {
				t.Fatalf("%s: replaced", goos)
			}
		}
	})
	t.Run("Linuxbrew goes through brew", func(t *testing.T) {
		h := stubUpdate(t, "1.0.0", "1.1.0")
		h.exe = "/home/linuxbrew/.linuxbrew/Cellar/silo-agent/1.0.0/bin/silo-agent"
		if code, _, errs := run(t, t.TempDir(), "update", "--yes"); len(h.pm) != 1 || h.pm[0].args[0] != "upgrade" {
			t.Fatalf("%d %q %+v", code, errs, h.pm)
		}
	})
	t.Run("Nix", func(t *testing.T) {
		h := stubUpdate(t, "1.0.0", "1.1.0")
		h.exe = "/nix/store/abc-silo-agent-1.0.0/bin/silo-agent"
		if code, _, errs := run(t, t.TempDir(), "update", "--yes"); code == 0 || !strings.Contains(errs, "Nix configuration") || len(h.pm) != 0 {
			t.Fatalf("%d %q", code, errs)
		}
	})
}

// An update run from silo-agent.exe leaves silo-agent.exe.old behind (its
// own image cannot be deleted while it runs). The next update removes it,
// even when there is nothing to update.
func TestNextUpdateRemovesOwnOldImage(t *testing.T) {
	h := stubUpdateOS(t, "windows", "1.1.0", "1.1.0")
	left := filepath.Join(filepath.Dir(h.exe), "silo-agent.exe.old")
	_ = os.WriteFile(left, []byte("previous image"), 0o755)
	if code, out, errs := run(t, t.TempDir(), "update", "--yes"); code != 0 || !strings.Contains(out, "up to date") {
		t.Fatalf("%d %q %q", code, out, errs)
	}
	if _, err := os.Stat(left); err == nil {
		t.Fatal("silo-agent.exe.old kept")
	}
}

// ... and so does the next daemon start (cmdStart calls this).
func TestDaemonStartRemovesOwnOldImage(t *testing.T) {
	h := stubUpdateOS(t, "windows", "1.0.0", "1.1.0")
	left := filepath.Join(filepath.Dir(h.exe), "silo-agent.exe.old")
	_ = os.WriteFile(left, []byte("previous image"), 0o755)
	cleanupOldBinariesInBackground()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(left); err != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("silo-agent.exe.old kept")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if h.read("silo-agent.exe") != "old" {
		t.Fatal("removed the live binary")
	}
}
