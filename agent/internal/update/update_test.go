package update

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
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// ---- versions ----

func TestParseVersion(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string
		ok   bool
	}{
		{"agent/v1.2.3", "1.2.3", true},
		{"v1.2.3", "1.2.3", true},
		{"1.2.3", "1.2.3", true},
		{"agent/v1.2.3-rc.1", "1.2.3-rc.1", true},
		{"1.2", "", false},
		{"dev", "", false},
		{"dc2401b-dirty", "", false},
		{"agent/v1.2.3-4-gdc2401b", "1.2.3-4-gdc2401b", true}, // git describe past a tag: a prerelease of 1.2.3
		{"v01.2.3", "", false},
		{"1.2.3-", "", false},
		{"relayd/v1.2.3", "", false},
	} {
		v, ok := ParseVersion(tc.in)
		if ok != tc.ok || (ok && v.String() != tc.want) {
			t.Errorf("ParseVersion(%q) = %q, %v; want %q, %v", tc.in, v.String(), ok, tc.want, tc.ok)
		}
	}
}

func TestCompare(t *testing.T) {
	order := []string{"0.9.9", "1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0", "1.0.1", "1.10.0", "2.0.0"}
	for i := range order {
		for j := range order {
			a, _ := ParseVersion(order[i])
			b, _ := ParseVersion(order[j])
			got := Compare(a, b)
			want := 0
			if i < j {
				want = -1
			} else if i > j {
				want = 1
			}
			if got != want {
				t.Errorf("Compare(%s, %s) = %d, want %d", order[i], order[j], got, want)
			}
		}
	}
}

// ---- checksums + signature ----

func TestParseChecksums(t *testing.T) {
	h := strings.Repeat("ab", 32)
	got, err := ParseChecksums([]byte(h + "  silo-agent_1.0.0_linux_amd64.tar.gz\n" + h + " *other.zip\n\n"))
	if err != nil || got["silo-agent_1.0.0_linux_amd64.tar.gz"] != h || got["other.zip"] != h {
		t.Fatalf("%v %v", got, err)
	}
	for _, bad := range []string{"zz  file\n", h + "\n", h[:10] + "  f\n", h + "  a/../b\n", h + "  f\n" + h + "  f\n"} {
		if _, err := ParseChecksums([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestVerifySignature(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	data := []byte("checksums")
	sig := ed25519.Sign(priv, data)
	b64 := []byte(base64.StdEncoding.EncodeToString(sig) + "\n")

	if err := VerifySignature(data, b64, []ed25519.PublicKey{otherPub, pub}); err != nil {
		t.Fatalf("base64 sig with second key: %v", err)
	}
	if err := VerifySignature(data, sig, []ed25519.PublicKey{pub}); err != nil {
		t.Fatalf("raw sig: %v", err)
	}
	if err := VerifySignature([]byte("tampered"), b64, []ed25519.PublicKey{pub}); err == nil {
		t.Fatal("tampered data accepted")
	}
	if err := VerifySignature(data, b64, []ed25519.PublicKey{otherPub}); err == nil {
		t.Fatal("wrong key accepted")
	}
	if err := VerifySignature(data, b64, nil); !errors.Is(err, ErrNoKeys) {
		t.Fatalf("no keys: %v", err)
	}
}

func TestParsePublicKeys(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	keys, err := ParsePublicKeys([]string{base64.StdEncoding.EncodeToString(pub)})
	if err != nil || len(keys) != 1 || !keys[0].Equal(pub) {
		t.Fatalf("%v %v", keys, err)
	}
	if _, err := ParsePublicKeys([]string{"AAAA"}); err == nil {
		t.Fatal("short key accepted")
	}
}

// ---- archive ----

func tarGz(t *testing.T, files map[string][]byte, modes map[string]int64) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		mode := int64(0o755)
		if m, ok := modes[name]; ok {
			mode = m
		}
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: mode, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write(body)
	}
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}

func TestExtractBinary(t *testing.T) {
	arc := tarGz(t, map[string][]byte{"LICENSE": []byte("mit"), "silo-agent": []byte("ELF...")}, nil)
	got, err := ExtractBinary(arc, "silo-agent", 1<<20)
	if err != nil || string(got) != "ELF..." {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := ExtractBinary(arc, "missing", 1<<20); err == nil {
		t.Fatal("missing file accepted")
	}
	if _, err := ExtractBinary(arc, "silo-agent", 3); err == nil {
		t.Fatal("size limit ignored")
	}
	// Only a top-level regular file counts, never a nested or link entry.
	nested := tarGz(t, map[string][]byte{"x/silo-agent": []byte("no")}, nil)
	if _, err := ExtractBinary(nested, "silo-agent", 1<<20); err == nil {
		t.Fatal("nested file accepted")
	}
	if _, err := ExtractBinary([]byte("not gzip"), "silo-agent", 1<<20); err == nil {
		t.Fatal("garbage accepted")
	}
}

// ---- release selection ----

func TestSelectRelease(t *testing.T) {
	rels := []ghRelease{
		{TagName: "relayd/v9.0.0"},
		{TagName: "agent/v1.3.0-rc.1", Prerelease: true},
		{TagName: "agent/v1.2.0"},
		{TagName: "agent/v1.10.0", Draft: true},
		{TagName: "agent/v1.4.0"},
		{TagName: "agent/vbogus"},
	}
	r, err := selectLatest(rels, false)
	if err != nil || r.TagName != "agent/v1.4.0" {
		t.Fatalf("%v %v", r.TagName, err)
	}
	r, err = selectLatest([]ghRelease{rels[1], rels[2]}, true)
	if err != nil || r.TagName != "agent/v1.3.0-rc.1" {
		t.Fatalf("pre: %v %v", r.TagName, err)
	}
	if _, err := selectLatest(rels[:1], false); err == nil {
		t.Fatal("no agent release must fail")
	}
}

func TestAssetName(t *testing.T) {
	v, _ := ParseVersion("1.2.3")
	if got := AssetName(v, "linux", "arm64"); got != "silo-agent_1.2.3_linux_arm64.tar.gz" {
		t.Fatal(got)
	}
	if got := AssetName(v, "windows", "amd64"); got != "silo-agent_1.2.3_windows_amd64.zip" {
		t.Fatal(got)
	}
}

// ---- end to end against a fake GitHub ----

type fakeGitHub struct {
	srv      *httptest.Server
	priv     ed25519.PrivateKey
	pub      ed25519.PublicKey
	files    map[string][]byte // release asset name -> body
	releases []ghRelease
	hits     map[string]int
}

func newFakeGitHub(t *testing.T, version string, bin []byte) *fakeGitHub {
	t.Helper()
	f := &fakeGitHub{files: map[string][]byte{}, hits: map[string]int{}}
	f.pub, f.priv, _ = ed25519.GenerateKey(rand.Reader)
	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.hits[r.URL.Path]++
		if r.URL.Path == "/repos/o/r/releases" {
			_ = json.NewEncoder(w).Encode(f.releases)
			return
		}
		if body, ok := f.files[strings.TrimPrefix(r.URL.Path, "/dl/")]; ok {
			_, _ = w.Write(body)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(f.srv.Close)
	v, _ := ParseVersion(version)
	name := AssetName(v, runtime.GOOS, runtime.GOARCH)
	f.files[name] = tarGz(t, map[string][]byte{"silo-agent": bin, "LICENSE": []byte("MIT")}, nil)
	f.resign()
	rel := ghRelease{TagName: "agent/v" + version}
	for _, n := range []string{name, "checksums.txt", "checksums.txt.sig"} {
		rel.Assets = append(rel.Assets, ghAsset{Name: n, URL: f.srv.URL + "/dl/" + n})
	}
	f.releases = []ghRelease{rel}
	return f
}

// resign recomputes checksums.txt for every archive and signs it.
func (f *fakeGitHub) resign() {
	var sums strings.Builder
	for name, body := range f.files {
		if strings.HasPrefix(name, "checksums") {
			continue
		}
		h := sha256.Sum256(body)
		fmt.Fprintf(&sums, "%s  %s\n", hex.EncodeToString(h[:]), name)
	}
	f.files["checksums.txt"] = []byte(sums.String())
	f.files["checksums.txt.sig"] = []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(f.priv, f.files["checksums.txt"])))
}

func (f *fakeGitHub) client() *Client {
	return &Client{API: f.srv.URL + "/repos/o/r", HTTP: f.srv.Client(), Keys: []ed25519.PublicKey{f.pub}, UserAgent: "test"}
}

func TestFetchVerifiedBinary(t *testing.T) {
	f := newFakeGitHub(t, "1.4.0", []byte("new binary"))
	c := f.client()
	rel, err := c.Latest(context.Background(), false)
	if err != nil || rel.Version.String() != "1.4.0" {
		t.Fatalf("%+v %v", rel, err)
	}
	bin, err := c.Fetch(context.Background(), rel, runtime.GOOS, runtime.GOARCH)
	if err != nil || string(bin) != "new binary" {
		t.Fatalf("%q %v", bin, err)
	}
	byTag, err := c.ByTag(context.Background(), "1.4.0")
	if err != nil || byTag.Tag != "agent/v1.4.0" {
		t.Fatalf("by tag: %+v %v", byTag, err)
	}
	if _, err := c.ByTag(context.Background(), "9.9.9"); err == nil {
		t.Fatal("unknown tag accepted")
	}
}

func TestFetchRejectsTampering(t *testing.T) {
	ctx := context.Background()
	v, _ := ParseVersion("1.4.0")
	name := AssetName(v, runtime.GOOS, runtime.GOARCH)

	t.Run("archive swapped, checksums untouched", func(t *testing.T) {
		f := newFakeGitHub(t, "1.4.0", []byte("good"))
		f.files[name] = tarGz(t, map[string][]byte{"silo-agent": []byte("evil")}, nil)
		rel, _ := f.client().Latest(ctx, false)
		if _, err := f.client().Fetch(ctx, rel, runtime.GOOS, runtime.GOARCH); err == nil || !strings.Contains(err.Error(), "checksum") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("archive and checksums swapped, not re-signed", func(t *testing.T) {
		f := newFakeGitHub(t, "1.4.0", []byte("good"))
		sig := f.files["checksums.txt.sig"]
		f.files[name] = tarGz(t, map[string][]byte{"silo-agent": []byte("evil")}, nil)
		f.resign()
		f.files["checksums.txt.sig"] = sig
		rel, _ := f.client().Latest(ctx, false)
		if _, err := f.client().Fetch(ctx, rel, runtime.GOOS, runtime.GOARCH); err == nil || !strings.Contains(err.Error(), "signature") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("signed by an unknown key", func(t *testing.T) {
		f := newFakeGitHub(t, "1.4.0", []byte("good"))
		_, f.priv, _ = ed25519.GenerateKey(rand.Reader)
		f.resign()
		rel, _ := f.client().Latest(ctx, false)
		if _, err := f.client().Fetch(ctx, rel, runtime.GOOS, runtime.GOARCH); err == nil || !strings.Contains(err.Error(), "signature") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("no signing keys in this build", func(t *testing.T) {
		f := newFakeGitHub(t, "1.4.0", []byte("good"))
		c := f.client()
		c.Keys = nil
		rel, _ := c.Latest(ctx, false)
		if _, err := c.Fetch(ctx, rel, runtime.GOOS, runtime.GOARCH); !errors.Is(err, ErrNoKeys) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("asset for this platform missing", func(t *testing.T) {
		f := newFakeGitHub(t, "1.4.0", []byte("good"))
		rel, _ := f.client().Latest(ctx, false)
		if _, err := f.client().Fetch(ctx, rel, "plan9", "mips"); err == nil || !strings.Contains(err.Error(), "plan9") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("plain http asset URL", func(t *testing.T) {
		f := newFakeGitHub(t, "1.4.0", []byte("good"))
		rel, _ := f.client().Latest(ctx, false)
		for i := range rel.assets {
			rel.assets[i].URL = strings.Replace(rel.assets[i].URL, "https://", "http://", 1)
		}
		if _, err := f.client().Fetch(ctx, rel, runtime.GOOS, runtime.GOARCH); err == nil || !strings.Contains(err.Error(), "https") {
			t.Fatalf("got %v", err)
		}
	})
}

// ---- install ----

func TestReplaceExecutable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("rename over a running .exe is not supported; the updater is Linux-only")
	}
	dir := t.TempDir()
	exe := filepath.Join(dir, "silo-agent")
	if err := os.WriteFile(exe, []byte("old"), 0o750); err != nil {
		t.Fatal(err)
	}
	var checked string
	err := ReplaceExecutable(exe, []byte("new"), func(tmp string) error {
		checked = tmp
		if b, _ := os.ReadFile(tmp); string(b) != "new" {
			return errors.New("temp file content")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(exe); string(b) != "new" {
		t.Fatalf("exe = %q", b)
	}
	if st, _ := os.Stat(exe); st.Mode().Perm() != 0o750 {
		t.Fatalf("mode %v, want the old file's 0750", st.Mode().Perm())
	}
	if filepath.Dir(checked) != dir {
		t.Fatalf("temp file %s not next to the executable (rename must stay on one filesystem)", checked)
	}

	// A failed check leaves the old binary and no temp files.
	err = ReplaceExecutable(exe, []byte("broken"), func(string) error { return errors.New("wrong version") })
	if err == nil || !strings.Contains(err.Error(), "wrong version") {
		t.Fatalf("got %v", err)
	}
	if b, _ := os.ReadFile(exe); string(b) != "new" {
		t.Fatalf("exe replaced despite failed check: %q", b)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 1 {
		t.Fatalf("leftover files: %v", ents)
	}
}

func TestManagedBy(t *testing.T) {
	for path, want := range map[string]string{
		"/opt/homebrew/Cellar/silo-agent/1.0.0/bin/silo-agent":                 "Homebrew",
		"/home/linuxbrew/.linuxbrew/Cellar/silo-agent/1.0.0/bin/silo-agent":    "Homebrew",
		"/nix/store/abc-silo-agent-1.0.0/bin/silo-agent":                       "Nix",
		`C:\Users\me\AppData\Local\Microsoft\WinGet\Packages\x\silo-agent.exe`: "winget",
		"/usr/local/bin/silo-agent":                                            "",
		"/home/me/.local/bin/silo-agent":                                       "",
	} {
		if got := ManagedBy(path); got != want {
			t.Errorf("ManagedBy(%s) = %q, want %q", path, got, want)
		}
	}
}
