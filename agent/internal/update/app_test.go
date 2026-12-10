package update

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
)

type tarEntry struct {
	name string
	body string
	mode int64
	typ  byte
	link string
}

func tarEntries(t *testing.T, entries ...tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		typ := e.typ
		if typ == 0 {
			typ = tar.TypeReg
		}
		h := &tar.Header{Name: e.name, Mode: e.mode, Typeflag: typ, Linkname: e.link}
		if typ == tar.TypeReg {
			h.Size = int64(len(e.body))
		}
		if h.Mode == 0 {
			h.Mode = 0o644
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write([]byte(e.body))
	}
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}

func appArchive(t *testing.T, ver string) []byte {
	return tarEntries(t,
		tarEntry{name: "LICENSE", body: "MIT"},
		tarEntry{name: "SiloAgent.app/", typ: tar.TypeDir, mode: 0o755},
		tarEntry{name: "SiloAgent.app/Contents/", typ: tar.TypeDir, mode: 0o755},
		tarEntry{name: "SiloAgent.app/Contents/Info.plist", body: "plist " + ver},
		tarEntry{name: "SiloAgent.app/Contents/MacOS/silo-notify", body: "helper " + ver, mode: 0o755},
		tarEntry{name: "SiloAgent.app/Contents/Resources/AppIcon.icns", body: "icon"},
		tarEntry{name: "silo-agent", body: "new " + ver, mode: 0o755},
	)
}

func filePaths(fs []File) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Path)
	}
	sort.Strings(out)
	return out
}

func TestExtractDir(t *testing.T) {
	files, err := ExtractDir(appArchive(t, "1"), AppBundle, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"Contents/Info.plist", "Contents/MacOS/silo-notify", "Contents/Resources/AppIcon.icns"}
	if got := filePaths(files); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("paths %v", got)
	}
	for _, f := range files {
		wantMode := os.FileMode(0o644)
		if f.Path == "Contents/MacOS/silo-notify" {
			wantMode = 0o755
			if string(f.Data) != "helper 1" {
				t.Fatalf("data %q", f.Data)
			}
		}
		if f.Mode != wantMode {
			t.Fatalf("%s mode %v", f.Path, f.Mode)
		}
	}

	// No bundle in the archive (Linux, older releases): nothing, no error.
	if files, err := ExtractDir(tarEntries(t, tarEntry{name: "silo-agent", body: "x"}), AppBundle, 1<<20); err != nil || files != nil {
		t.Fatalf("%v %v", files, err)
	}
	// "./" prefixes are fine.
	if files, err := ExtractDir(tarEntries(t, tarEntry{name: "./SiloAgent.app/Contents/Info.plist", body: "p"}), AppBundle, 1<<20); err != nil || len(files) != 1 {
		t.Fatalf("%v %v", files, err)
	}

	for name, arc := range map[string][]byte{
		"parent":   tarEntries(t, tarEntry{name: "SiloAgent.app/../evil", body: "x"}),
		"nested":   tarEntries(t, tarEntry{name: "SiloAgent.app/Contents/../../evil", body: "x"}),
		"symlink":  tarEntries(t, tarEntry{name: "SiloAgent.app/Contents/MacOS/silo-notify", typ: tar.TypeSymlink, link: "/bin/sh"}),
		"hardlink": tarEntries(t, tarEntry{name: "SiloAgent.app/Contents/x", typ: tar.TypeLink, link: "silo-agent"}),
		"twice": tarEntries(t,
			tarEntry{name: "SiloAgent.app/Contents/Info.plist", body: "a"},
			tarEntry{name: "SiloAgent.app/Contents/Info.plist", body: "b"}),
		"too big":  tarEntries(t, tarEntry{name: "SiloAgent.app/Contents/big", body: strings.Repeat("x", 100)}),
		"not gzip": []byte("nope"),
	} {
		if _, err := ExtractDir(arc, AppBundle, 64); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The limit is for the whole bundle, not each file.
	split := tarEntries(t,
		tarEntry{name: "SiloAgent.app/a", body: strings.Repeat("x", 40)},
		tarEntry{name: "SiloAgent.app/b", body: strings.Repeat("x", 40)})
	if _, err := ExtractDir(split, AppBundle, 64); err == nil {
		t.Error("total over the limit accepted")
	}
}

func readTree(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		rel, _ := filepath.Rel(root, p)
		out[filepath.ToSlash(rel)] = string(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestInstallApp(t *testing.T) {
	dir := t.TempDir()
	v1, err := ExtractDir(appArchive(t, "1"), AppBundle, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if err := InstallApp(dir, v1); err != nil {
		t.Fatal(err)
	}
	app := filepath.Join(dir, AppBundle)
	if got := readTree(t, app); got["Contents/MacOS/silo-notify"] != "helper 1" || len(got) != 3 {
		t.Fatalf("tree %v", got)
	}
	if runtime.GOOS != "windows" {
		st, err := os.Stat(filepath.Join(app, "Contents/MacOS/silo-notify"))
		if err != nil || st.Mode().Perm() != 0o755 {
			t.Fatalf("helper mode %v %v", st, err)
		}
	}

	// Replacing drops files the new bundle no longer has.
	_ = os.WriteFile(filepath.Join(app, "Contents/stale"), []byte("x"), 0o644)
	v2, _ := ExtractDir(appArchive(t, "2"), AppBundle, 1<<20)
	if err := InstallApp(dir, v2); err != nil {
		t.Fatal(err)
	}
	if got := readTree(t, app); got["Contents/MacOS/silo-notify"] != "helper 2" || got["Contents/stale"] != "" || len(got) != 3 {
		t.Fatalf("tree %v", got)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 1 {
		t.Fatalf("leftovers %v", ents)
	}

	// Nothing to install leaves the bundle alone.
	if err := InstallApp(dir, nil); err != nil {
		t.Fatal(err)
	}
	if got := readTree(t, app); got["Contents/MacOS/silo-notify"] != "helper 2" {
		t.Fatalf("tree %v", got)
	}
}

func TestInstallAppKeepsOldOnFailure(t *testing.T) {
	dir := t.TempDir()
	v1, _ := ExtractDir(appArchive(t, "1"), AppBundle, 1<<20)
	if err := InstallApp(dir, v1); err != nil {
		t.Fatal(err)
	}
	v2, _ := ExtractDir(appArchive(t, "2"), AppBundle, 1<<20)
	calls := 0
	rename = func(from, to string) error {
		calls++
		if calls == 2 { // moving the new bundle into place
			return errors.New("disk on fire")
		}
		return os.Rename(from, to)
	}
	t.Cleanup(func() { rename = os.Rename })
	if err := InstallApp(dir, v2); err == nil || !strings.Contains(err.Error(), "disk on fire") {
		t.Fatalf("err %v", err)
	}
	if got := readTree(t, filepath.Join(dir, AppBundle)); got["Contents/MacOS/silo-notify"] != "helper 1" {
		t.Fatalf("old bundle lost: %v", got)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 1 {
		t.Fatalf("leftovers %v", ents)
	}
}

func TestInstallAppRefusesUnsafePaths(t *testing.T) {
	dir := t.TempDir()
	for _, p := range []string{"../evil", "/abs", "", "Contents/../../evil"} {
		if err := InstallApp(dir, []File{{Path: p, Mode: 0o644, Data: []byte("x")}}); err == nil {
			t.Errorf("%q accepted", p)
		}
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatalf("leftovers %v", ents)
	}
}

func TestFetchPayloadCarriesApp(t *testing.T) {
	f := newFakeGitHub(t, "1.4.0", []byte("unused"))
	v, _ := ParseVersion("1.4.0")
	name := AssetName(v, "darwin", "arm64")
	f.files[name] = appArchive(t, "1.4.0")
	f.resign()
	f.releases[0].Assets = append(f.releases[0].Assets, ghAsset{Name: name, URL: f.srv.URL + "/dl/" + name})
	c := f.client()
	rel, err := c.Latest(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	p, err := c.FetchPayload(context.Background(), rel, "darwin", "arm64")
	if err != nil || len(p.Binaries) != 1 || string(p.Binaries[0].Data) != "new 1.4.0" || len(p.App) != 3 {
		t.Fatalf("%+v %v", p, err)
	}
	// Linux archives carry no bundle.
	p, err = c.FetchPayload(context.Background(), rel, "linux", "amd64")
	if err != nil || p.App != nil || len(p.Binaries) != 1 {
		t.Fatalf("%+v %v", p, err)
	}
}
