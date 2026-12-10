package update

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

type zipEntry struct {
	name string
	body []byte
	dir  bool
}

func zipOf(t *testing.T, entries ...zipEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		h := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		if e.dir {
			h.SetMode(os.ModeDir | 0o755)
		} else {
			h.SetMode(0o755)
		}
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		if !e.dir {
			_, _ = w.Write(e.body)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func windowsZip(t *testing.T, console, gui string) []byte {
	return zipOf(t,
		zipEntry{name: "LICENSE", body: []byte("MIT")},
		zipEntry{name: "README.md", body: []byte("readme")},
		zipEntry{name: "silo-agent.exe", body: []byte(console)},
		zipEntry{name: "silo-agentw.exe", body: []byte(gui)},
	)
}

func TestBinaryNames(t *testing.T) {
	if got := BinaryNames("windows"); strings.Join(got, ",") != "silo-agent.exe,silo-agentw.exe" {
		t.Fatal(got)
	}
	for _, goos := range []string{"linux", "darwin"} {
		if got := BinaryNames(goos); strings.Join(got, ",") != "silo-agent" {
			t.Fatal(goos, got)
		}
	}
}

func TestExtractZip(t *testing.T) {
	names := []string{"silo-agent.exe", "silo-agentw.exe"}
	got, err := ExtractZip(windowsZip(t, "MZ console", "MZ gui"), names, 1<<20)
	if err != nil || string(got["silo-agent.exe"]) != "MZ console" || string(got["silo-agentw.exe"]) != "MZ gui" || len(got) != 2 {
		t.Fatalf("%q %v", got, err)
	}
	// "./name" is the same top-level file.
	if got, err := ExtractZip(zipOf(t, zipEntry{name: "./silo-agent.exe", body: []byte("a")}, zipEntry{name: "silo-agentw.exe", body: []byte("b")}), names, 1<<20); err != nil || string(got["silo-agent.exe"]) != "a" {
		t.Fatalf("./ prefix: %q %v", got, err)
	}

	for name, arc := range map[string][]byte{
		"missing gui binary": zipOf(t, zipEntry{name: "silo-agent.exe", body: []byte("a")}),
		"over the size limit": zipOf(t, zipEntry{name: "silo-agent.exe", body: bytes.Repeat([]byte("a"), 2<<20)},
			zipEntry{name: "silo-agentw.exe", body: []byte("b")}),
		"parent traversal": zipOf(t, zipEntry{name: "../silo-agent.exe", body: []byte("evil")},
			zipEntry{name: "silo-agent.exe", body: []byte("a")}, zipEntry{name: "silo-agentw.exe", body: []byte("b")}),
		"backslash traversal": zipOf(t, zipEntry{name: `..\..\Startup\x.exe`, body: []byte("evil")},
			zipEntry{name: "silo-agent.exe", body: []byte("a")}, zipEntry{name: "silo-agentw.exe", body: []byte("b")}),
		"absolute path": zipOf(t, zipEntry{name: "/etc/passwd", body: []byte("evil")},
			zipEntry{name: "silo-agent.exe", body: []byte("a")}, zipEntry{name: "silo-agentw.exe", body: []byte("b")}),
		"drive letter": zipOf(t, zipEntry{name: `C:\Windows\x.exe`, body: []byte("evil")},
			zipEntry{name: "silo-agent.exe", body: []byte("a")}, zipEntry{name: "silo-agentw.exe", body: []byte("b")}),
		"duplicate entry": zipOf(t, zipEntry{name: "silo-agent.exe", body: []byte("a")},
			zipEntry{name: "silo-agent.exe", body: []byte("evil")}, zipEntry{name: "silo-agentw.exe", body: []byte("b")}),
		"duplicate via ./": zipOf(t, zipEntry{name: "silo-agent.exe", body: []byte("a")},
			zipEntry{name: "./silo-agent.exe", body: []byte("evil")}, zipEntry{name: "silo-agentw.exe", body: []byte("b")}),
		"nested only": zipOf(t, zipEntry{name: "x/silo-agent.exe", body: []byte("a")}, zipEntry{name: "silo-agentw.exe", body: []byte("b")}),
		"directory named like the binary": zipOf(t, zipEntry{name: "silo-agent.exe/", dir: true},
			zipEntry{name: "silo-agentw.exe", body: []byte("b")}),
		"not a zip": []byte("PK? no"),
	} {
		if _, err := ExtractZip(arc, names, 1<<20); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestFetchWindowsZip(t *testing.T) {
	f := newFakeGitHub(t, "1.4.0", []byte("unused"))
	v, _ := ParseVersion("1.4.0")
	name := AssetName(v, "windows", "arm64")
	f.files[name] = windowsZip(t, "console 1.4.0", "gui 1.4.0")
	f.resign()
	f.releases[0].Assets = append(f.releases[0].Assets, ghAsset{Name: name, URL: f.srv.URL + "/dl/" + name})
	c := f.client()
	rel, err := c.Latest(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	bins, err := c.Fetch(context.Background(), rel, "windows", "arm64")
	if err != nil || len(bins) != 2 || bins[0].Name != "silo-agent.exe" || string(bins[0].Data) != "console 1.4.0" ||
		bins[1].Name != "silo-agentw.exe" || string(bins[1].Data) != "gui 1.4.0" {
		t.Fatalf("%+v %v", bins, err)
	}
	// A zip that matches its checksum but lacks the GUI binary is refused.
	f.files[name] = zipOf(t, zipEntry{name: "silo-agent.exe", body: []byte("console")})
	f.resign()
	if _, err := c.Fetch(context.Background(), rel, "windows", "arm64"); err == nil || !strings.Contains(err.Error(), "silo-agentw.exe") {
		t.Fatalf("got %v", err)
	}
}

func dirFiles(t *testing.T, dir string) map[string]string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, e := range ents {
		b, _ := os.ReadFile(filepath.Join(dir, e.Name()))
		out[e.Name()] = string(b)
	}
	return out
}

func keys(m map[string]string) []string {
	var k []string
	for n := range m {
		k = append(k, n)
	}
	sort.Strings(k)
	return k
}

func writeFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for n, b := range files {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(b), 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

func winBins(console, gui string) []Binary {
	return []Binary{{Name: "silo-agent.exe", Data: []byte(console)}, {Name: "silo-agentw.exe", Data: []byte(gui)}}
}

func TestReplaceFiles(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{"silo-agent.exe": "old console", "silo-agentw.exe": "old gui", "LICENSE": "MIT"})
	var checked string
	err := ReplaceFiles(dir, winBins("new console", "new gui"), func(tmp string) error {
		if filepath.Dir(tmp) != dir || filepath.Ext(tmp) != ".exe" {
			t.Errorf("checked %s: want an .exe next to the old one", tmp)
		}
		b, _ := os.ReadFile(tmp)
		checked = string(b)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if checked != "new console" {
		t.Fatalf("checked %q, want the console binary", checked)
	}
	got := dirFiles(t, dir)
	want := map[string]string{
		"LICENSE": "MIT", "silo-agent.exe": "new console", "silo-agentw.exe": "new gui",
		"silo-agent.exe.old": "old console", "silo-agentw.exe.old": "old gui",
	}
	if strings.Join(keys(got), ",") != strings.Join(keys(want), ",") {
		t.Fatalf("files %v, want %v", keys(got), keys(want))
	}
	for n, b := range want {
		if got[n] != b {
			t.Errorf("%s = %q, want %q", n, got[n], b)
		}
	}

	// A second update while the first .old files are still there (and, on
	// Windows, maybe still running) keeps working.
	if err := ReplaceFiles(dir, winBins("newer console", "newer gui"), nil); err != nil {
		t.Fatal(err)
	}
	if got := dirFiles(t, dir); got["silo-agent.exe"] != "newer console" || got["silo-agentw.exe"] != "newer gui" {
		t.Fatalf("%v", got)
	}

	// The GUI binary may be missing from an older install.
	dir2 := t.TempDir()
	writeFiles(t, dir2, map[string]string{"silo-agent.exe": "old console"})
	if err := ReplaceFiles(dir2, winBins("c", "g"), nil); err != nil {
		t.Fatal(err)
	}
	if got := dirFiles(t, dir2); got["silo-agent.exe"] != "c" || got["silo-agentw.exe"] != "g" || got["silo-agent.exe.old"] != "old console" {
		t.Fatalf("%v", got)
	}
}

func TestReplaceFilesFailedCheckChangesNothing(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{"silo-agent.exe": "old console", "silo-agentw.exe": "old gui"})
	err := ReplaceFiles(dir, winBins("bad", "bad"), func(string) error { return errors.New("wrong version") })
	if err == nil || !strings.Contains(err.Error(), "wrong version") {
		t.Fatalf("got %v", err)
	}
	if got := dirFiles(t, dir); len(got) != 2 || got["silo-agent.exe"] != "old console" || got["silo-agentw.exe"] != "old gui" {
		t.Fatalf("%v", got)
	}
}

func TestReplaceFilesRollsBack(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{"silo-agent.exe": "old console", "silo-agentw.exe": "old gui"})
	orig := rename
	t.Cleanup(func() { rename = orig })
	// Fail when the new GUI binary goes into place: the console binary was
	// already swapped and must be put back.
	rename = func(from, to string) error {
		if filepath.Base(to) == "silo-agentw.exe" && strings.HasPrefix(filepath.Base(from), ".silo-agent-update-") {
			return errors.New("access denied")
		}
		return orig(from, to)
	}
	err := ReplaceFiles(dir, winBins("new console", "new gui"), nil)
	if err == nil || !strings.Contains(err.Error(), "access denied") {
		t.Fatalf("got %v", err)
	}
	if got := dirFiles(t, dir); len(got) != 2 || got["silo-agent.exe"] != "old console" || got["silo-agentw.exe"] != "old gui" {
		t.Fatalf("after rollback: %v", got)
	}
}

func TestMoveAsideAndRestore(t *testing.T) {
	dir, trash := t.TempDir(), t.TempDir()
	writeFiles(t, dir, map[string]string{"silo-agent.exe": "console", "silo-agentw.exe": "gui"})
	moved, err := MoveAside(dir, []string{"silo-agent.exe", "silo-agentw.exe", "absent.exe"}, trash)
	if err != nil || len(moved) != 2 {
		t.Fatalf("%v %v", moved, err)
	}
	if got := dirFiles(t, dir); len(got) != 0 {
		t.Fatalf("left in place: %v", got)
	}
	if got := dirFiles(t, trash); got["silo-agent.exe.old"] != "console" || got["silo-agentw.exe.old"] != "gui" {
		t.Fatalf("trash: %v", got)
	}
	// A package manager put a new console binary in place but not the GUI
	// one: only the missing file comes back.
	writeFiles(t, dir, map[string]string{"silo-agent.exe": "new console"})
	restored, err := RestoreMoved(moved)
	if err != nil || len(restored) != 1 || restored[0] != filepath.Join(dir, "silo-agentw.exe") {
		t.Fatalf("%v %v", restored, err)
	}
	if got := dirFiles(t, dir); got["silo-agent.exe"] != "new console" || got["silo-agentw.exe"] != "gui" {
		t.Fatalf("%v", got)
	}

	// A trash directory on another volume (rename fails) falls back to an
	// .old file next to the original.
	orig := rename
	t.Cleanup(func() { rename = orig })
	rename = func(from, to string) error {
		if filepath.Dir(to) == trash {
			return errors.New("not same device")
		}
		return orig(from, to)
	}
	moved, err = MoveAside(dir, []string{"silo-agent.exe"}, trash)
	if err != nil || len(moved) != 1 || moved[0].To != filepath.Join(dir, "silo-agent.exe.old") {
		t.Fatalf("%+v %v", moved, err)
	}
}

func TestRemoveOld(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{
		"silo-agent.exe": "keep", "silo-agentw.exe": "keep", "LICENSE": "keep", "notes.old": "keep",
		"silo-agent.exe.old": "x", "silo-agentw.exe.old": "x", "silo-agent.exe.1a2b3c4d.old": "x", "SILO-AGENTW.EXE.7.OLD": "x",
	})
	_ = os.Mkdir(filepath.Join(dir, "silo-agent.dir.old"), 0o755)
	RemoveOld(dir, filepath.Join(dir, "missing")) // a missing dir is ignored
	got := dirFiles(t, dir)
	if strings.Join(keys(got), ",") != "LICENSE,notes.old,silo-agent.dir.old,silo-agent.exe,silo-agentw.exe" {
		t.Fatalf("%v", keys(got))
	}
}
