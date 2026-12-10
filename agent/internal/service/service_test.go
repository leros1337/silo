package service

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

var update = flag.Bool("update", false, "rewrite golden files")

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	p := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(p, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("%v (run with -update)", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s differs from golden:\n--- got\n%s\n--- want\n%s", name, got, want)
	}
}

var macSpec = Spec{
	Exe:     "/Users/alice/bin/silo-agent",
	Home:    "/Users/alice/silo dev & test",
	LogFile: "/Users/alice/Library/Logs/silo/agent.log",
	SetEnv:  true,
	Socket:  "/Users/alice/.silo/agent.sock",
}

func TestGoldenPlist(t *testing.T) {
	golden(t, "launchd.plist", LaunchdPlist(macSpec, "/Users/alice/Library/Logs/silo/agent.stderr.log"))
	plain := macSpec
	plain.Home, plain.SetEnv = "", false
	golden(t, "launchd-default.plist", LaunchdPlist(plain, "/Users/alice/Library/Logs/silo/agent.stderr.log"))
}

func TestGoldenSystemdUnit(t *testing.T) {
	golden(t, "silo-agent.service", SystemdUnit(Spec{Exe: "/home/alice/my bin/silo-agent", Home: `/home/alice/100%"silo"`}))
}

func TestWindowsRunValue(t *testing.T) {
	got := WindowsRunValue(`C:\Program Files\Silo\silo-agentw.exe`,
		[]string{"--home", `C:\Users\Alice\silo "dev"\`, "start", "--log-file", `C:\Users\Alice\AppData\Local\silo\agent.log`})
	want := `"C:\Program Files\Silo\silo-agentw.exe" --home "C:\Users\Alice\silo \"dev\"\\" start --log-file C:\Users\Alice\AppData\Local\silo\agent.log`
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func TestArgs(t *testing.T) {
	got := Args(Spec{Home: "/h", LogFile: "/l"}, "--launchd-setenv")
	if want := []string{"--home", "/h", "start", "--log-file", "/l", "--launchd-setenv"}; !slices.Equal(got, want) {
		t.Fatalf("%v", got)
	}
	if got := Args(Spec{}); !slices.Equal(got, []string{"start"}) {
		t.Fatalf("%v", got)
	}
}

func TestCheckExecutable(t *testing.T) {
	for _, p := range []string{
		"/var/folders/xy/T/go-build3412/b001/exe/silo-agent",
		`C:\Users\me\AppData\Local\Temp\go-build123\b001\exe\silo-agent.exe`,
	} {
		if err := CheckExecutable(p); err == nil || !strings.Contains(err.Error(), "go build") {
			t.Fatalf("%s: %v", p, err)
		}
	}
	if err := CheckExecutable("/usr/local/bin/silo-agent"); err != nil {
		t.Fatal(err)
	}
}

// ---- fake command runner ----

type fakeRunner struct {
	mu      sync.Mutex
	calls   []string
	respond func(cmd string) ([]byte, error)
}

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	cmd := strings.Join(append([]string{name}, args...), " ")
	f.mu.Lock()
	f.calls = append(f.calls, cmd)
	f.mu.Unlock()
	if f.respond != nil {
		return f.respond(cmd)
	}
	return nil, nil
}

func (f *fakeRunner) has(prefix string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.ContainsFunc(f.calls, func(c string) bool { return strings.HasPrefix(c, prefix) })
}

func newLaunchd(t *testing.T, r *fakeRunner) *Launchd {
	t.Helper()
	spec := macSpec
	spec.Home = ""
	home := t.TempDir()
	// Install creates the log directory: keep it inside the test's home, never a real path.
	spec.LogFile = filepath.Join(home, "Library", "Logs", "silo", "agent.log")
	return &Launchd{Spec: spec, UserHome: home, UID: 501, Runner: r, Sleep: func(time.Duration) {}}
}

func TestLaunchdInstall(t *testing.T) {
	attempts := 0
	r := &fakeRunner{respond: func(cmd string) ([]byte, error) {
		switch {
		case strings.HasPrefix(cmd, "launchctl bootout"):
			return []byte("Boot-out failed: 3: No such process"), errors.New("exit 3")
		case strings.HasPrefix(cmd, "launchctl bootstrap"):
			attempts++
			if attempts == 1 {
				return []byte("Bootstrap failed: 5: Input/output error"), errors.New("exit 5")
			}
		}
		return nil, nil
	}}
	l := newLaunchd(t, r)
	var out bytes.Buffer
	if err := l.Install(context.Background(), &out); err != nil {
		t.Fatal(err)
	}
	plist, err := os.ReadFile(l.PlistPath())
	if err != nil || !bytes.Equal(plist, LaunchdPlist(l.Spec, l.stderrPath())) {
		t.Fatalf("plist: %v", err)
	}
	if !r.has("launchctl bootout gui/501 "+l.PlistPath()) || !r.has("launchctl bootstrap gui/501 "+l.PlistPath()) || attempts != 2 {
		t.Fatalf("calls %v attempts %d", r.calls, attempts)
	}
	// Unix permission bits only (Windows reports 0777 and uses ACLs).
	if st, _ := os.Stat(filepath.Dir(l.Spec.LogFile)); runtime.GOOS != "windows" && st != nil && st.Mode().Perm() != 0o700 {
		t.Fatalf("log dir mode %v", st.Mode().Perm())
	}
}

func TestLaunchdInstallFailsAfterRetries(t *testing.T) {
	r := &fakeRunner{respond: func(cmd string) ([]byte, error) {
		if strings.HasPrefix(cmd, "launchctl bootstrap") {
			return []byte("Bootstrap failed: 5"), errors.New("exit 5")
		}
		return nil, nil
	}}
	if err := newLaunchd(t, r).Install(context.Background(), &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "Bootstrap failed") {
		t.Fatalf("got %v", err)
	}
}

func TestLaunchdRefusesGoRunBinary(t *testing.T) {
	r := &fakeRunner{}
	l := newLaunchd(t, r)
	l.Spec.Exe = "/private/var/folders/T/go-build99/b001/exe/silo-agent"
	if err := l.Install(context.Background(), &bytes.Buffer{}); err == nil {
		t.Fatal("expected refusal")
	}
	if len(r.calls) != 0 {
		t.Fatalf("no commands expected: %v", r.calls)
	}
	if _, err := os.Stat(l.PlistPath()); err == nil {
		t.Fatal("plist written")
	}
}

func TestLaunchdUninstallUnsetsOnlyOurValue(t *testing.T) {
	for _, tc := range []struct {
		env   string
		unset bool
	}{{macSpec.Socket + "\n", true}, {"/somebody/else.sock\n", false}, {"", false}} {
		r := &fakeRunner{respond: func(cmd string) ([]byte, error) {
			if cmd == "launchctl getenv SSH_AUTH_SOCK" {
				return []byte(tc.env), nil
			}
			return nil, nil
		}}
		l := newLaunchd(t, r)
		_ = os.MkdirAll(filepath.Dir(l.PlistPath()), 0o755)
		_ = os.WriteFile(l.PlistPath(), []byte("x"), 0o644)
		if err := l.Uninstall(context.Background(), &bytes.Buffer{}); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(l.PlistPath()); err == nil {
			t.Fatal("plist not removed")
		}
		if !r.has("launchctl bootout gui/501/" + Label) {
			t.Fatalf("calls %v", r.calls)
		}
		if r.has("launchctl unsetenv SSH_AUTH_SOCK") != tc.unset {
			t.Fatalf("env %q: unset=%v calls %v", tc.env, !tc.unset, r.calls)
		}
	}
}

func TestLaunchdRestartAndStatus(t *testing.T) {
	r := &fakeRunner{respond: func(cmd string) ([]byte, error) {
		if strings.HasPrefix(cmd, "launchctl print") {
			return []byte("gui/501/pro.neechan.silo.agent = {\n\tactive count = 1\n\tstate = running\n\tpid = 4242\n}\n"), nil
		}
		return nil, nil
	}}
	l := newLaunchd(t, r)
	if err := l.Restart(context.Background(), &bytes.Buffer{}); err != nil || !r.has("launchctl kickstart -k gui/501/"+Label) {
		t.Fatalf("restart %v %v", err, r.calls)
	}
	var out bytes.Buffer
	_ = l.Status(context.Background(), &out)
	if !strings.Contains(out.String(), "not installed") || !strings.Contains(out.String(), "running (pid 4242)") {
		t.Fatalf("status: %s", out.String())
	}
}

func TestLaunchdSetenvHelpers(t *testing.T) {
	r := &fakeRunner{respond: func(cmd string) ([]byte, error) {
		if cmd == "launchctl getenv SSH_AUTH_SOCK" {
			return []byte("/mine.sock\n"), nil
		}
		return nil, nil
	}}
	if err := LaunchdSetenv(context.Background(), r, "/mine.sock"); err != nil || !r.has("launchctl setenv SSH_AUTH_SOCK /mine.sock") {
		t.Fatal(r.calls)
	}
	if LaunchdUnsetenvIfOurs(context.Background(), r, "/other.sock") || r.has("launchctl unsetenv") {
		t.Fatal("must not unset a foreign value")
	}
	if !LaunchdUnsetenvIfOurs(context.Background(), r, "/mine.sock") || !r.has("launchctl unsetenv SSH_AUTH_SOCK") {
		t.Fatal("should unset our value")
	}
}

func TestSystemd(t *testing.T) {
	r := &fakeRunner{respond: func(cmd string) ([]byte, error) {
		switch cmd {
		case "systemctl --user is-enabled " + UnitName:
			return []byte("enabled\n"), nil
		case "systemctl --user is-active " + UnitName:
			return []byte("active\n"), nil
		}
		return nil, nil
	}}
	s := &Systemd{Spec: Spec{Exe: "/usr/bin/silo-agent"}, ConfigHome: t.TempDir(), Runner: r}
	if err := s.Install(context.Background(), &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	unit, err := os.ReadFile(s.UnitPath())
	if err != nil || !bytes.Equal(unit, SystemdUnit(s.Spec)) {
		t.Fatal("unit not written")
	}
	for _, c := range []string{"systemctl --user daemon-reload", "systemctl --user enable " + UnitName, "systemctl --user restart " + UnitName} {
		if !r.has(c) {
			t.Fatalf("missing %q in %v", c, r.calls)
		}
	}
	var out bytes.Buffer
	_ = s.Status(context.Background(), &out)
	if !strings.Contains(out.String(), "enabled") || !strings.Contains(out.String(), "active") {
		t.Fatal(out.String())
	}
	if err := s.Restart(context.Background(), &out); err != nil || !r.has("systemctl --user restart "+UnitName) {
		t.Fatal(err)
	}
	if err := s.Uninstall(context.Background(), &out); err != nil || !r.has("systemctl --user disable --now "+UnitName) {
		t.Fatal(err)
	}
	if _, err := os.Stat(s.UnitPath()); err == nil {
		t.Fatal("unit not removed")
	}
}

// ---- Windows logic with fake hooks ----

type fakeWin struct {
	run      map[string]string
	env      map[string]string
	exists   map[string]bool
	running  bool
	started  []string
	stopped  int
	broadcas int
	approved map[string]bool // StartupApproved state; missing = no entry

	inConsole  bool       // this process runs in the active console session
	signedIn   bool       // this user is signed in interactively
	schtasks   [][]string // schtasks.exe calls
	schtaskErr map[string]error
	taskStarts bool // whether `schtasks /Run` brings the agent up
}

func newFakeWin() *fakeWin {
	return &fakeWin{run: map[string]string{}, env: map[string]string{}, exists: map[string]bool{},
		inConsole: true, signedIn: true, taskStarts: true}
}

func (f *fakeWin) SessionState() (bool, bool) { return f.inConsole, f.signedIn }
func (f *fakeWin) Schtasks(args ...string) ([]byte, error) {
	f.schtasks = append(f.schtasks, args)
	if err := f.schtaskErr[args[0]]; err != nil {
		return []byte("ERROR: " + err.Error()), err
	}
	if args[0] == "/Run" && f.taskStarts {
		f.running = true
	}
	return []byte("SUCCESS"), nil
}

func (f *fakeWin) SetRunValue(n, v string) error { f.run[n] = v; return nil }
func (f *fakeWin) DeleteRunValue(n string) error { delete(f.run, n); return nil }
func (f *fakeWin) GetRunValue(n string) (string, bool, error) {
	v, ok := f.run[n]
	return v, ok, nil
}
func (f *fakeWin) GetUserEnv(n string) (string, bool, error) { v, ok := f.env[n]; return v, ok, nil }
func (f *fakeWin) SetUserEnv(n, v string) error              { f.env[n] = v; return nil }
func (f *fakeWin) DeleteUserEnv(n string) error              { delete(f.env, n); return nil }
func (f *fakeWin) BroadcastEnvChange()                       { f.broadcas++ }
func (f *fakeWin) FileExists(p string) bool                  { return f.exists[p] }
func (f *fakeWin) AgentRunning() bool                        { return f.running }
func (f *fakeWin) StartupApproved(n string) (bool, bool) {
	v, ok := f.approved[n]
	return v, ok
}
func (f *fakeWin) StopAgent() error { f.stopped++; f.running = false; return nil }
func (f *fakeWin) StartDetached(exe string, args []string) error {
	f.started = append(f.started, WindowsRunValue(exe, args))
	f.running = true
	return nil
}

const winExe = `C:\Tools\silo\silo-agent.exe`

func winSpec() Spec {
	return Spec{Exe: winExe, LogFile: `C:\Users\L\AppData\Local\silo\agent.log`, Pipe: `\\.\pipe\silo-ssh-agent`}
}

func TestWindowsInstallPrefersAgentW(t *testing.T) {
	h := newFakeWin()
	h.exists[`C:\Tools\silo\silo-agentw.exe`] = true
	w := &Windows{Spec: winSpec(), Hooks: h}
	w.Spec.SetEnv = true
	var out bytes.Buffer
	if err := w.Install(context.Background(), &out); err != nil {
		t.Fatal(err)
	}
	want := `C:\Tools\silo\silo-agentw.exe start --log-file C:\Users\L\AppData\Local\silo\agent.log`
	if h.run[RunValueName] != want || len(h.started) != 1 || h.started[0] != want {
		t.Fatalf("run=%q started=%v", h.run[RunValueName], h.started)
	}
	if h.env["SSH_AUTH_SOCK"] != `\\.\pipe\silo-ssh-agent` || h.broadcas != 1 {
		t.Fatalf("env %v broadcasts %d", h.env, h.broadcas)
	}
	if strings.Contains(out.String(), "console window") {
		t.Fatal("no console warning expected")
	}
	// Installing again while running does not start a second agent.
	_ = w.Install(context.Background(), &out)
	if len(h.started) != 1 {
		t.Fatal("started twice")
	}
}

func TestWindowsInstallFallsBackToConsoleBinary(t *testing.T) {
	h := newFakeWin()
	w := &Windows{Spec: winSpec(), Hooks: h}
	var out bytes.Buffer
	if err := w.Install(context.Background(), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h.run[RunValueName], winExe) || !strings.Contains(out.String(), "console window") {
		t.Fatalf("run=%q out=%s", h.run[RunValueName], out.String())
	}
	if _, ok := h.env["SSH_AUTH_SOCK"]; ok {
		t.Fatal("env must be opt-in")
	}
}

func TestWindowsUninstall(t *testing.T) {
	for _, ours := range []bool{true, false} {
		h := newFakeWin()
		h.run[RunValueName] = "x"
		h.running = true
		if ours {
			h.env["SSH_AUTH_SOCK"] = `\\.\pipe\silo-ssh-agent`
		} else {
			h.env["SSH_AUTH_SOCK"] = `\\.\pipe\openssh-ssh-agent`
		}
		w := &Windows{Spec: winSpec(), Hooks: h}
		if err := w.Uninstall(context.Background(), &bytes.Buffer{}); err != nil {
			t.Fatal(err)
		}
		_, envLeft := h.env["SSH_AUTH_SOCK"]
		if _, ok := h.run[RunValueName]; ok || h.stopped != 1 || envLeft == ours {
			t.Fatalf("ours=%v run=%v stopped=%d env=%v", ours, h.run, h.stopped, h.env)
		}
	}
}

func TestWindowsStatusAndRestart(t *testing.T) {
	h := newFakeWin()
	w := &Windows{Spec: winSpec(), Hooks: h}
	var out bytes.Buffer
	_ = w.Status(context.Background(), &out)
	if !strings.Contains(out.String(), "not installed") || !strings.Contains(out.String(), "not answering") {
		t.Fatal(out.String())
	}
	h.run[RunValueName] = "cmd"
	h.running = true
	out.Reset()
	_ = w.Status(context.Background(), &out)
	if !strings.Contains(out.String(), "cmd") || !strings.Contains(out.String(), "answering") {
		t.Fatal(out.String())
	}
	if err := w.Restart(context.Background(), &out); err != nil || h.stopped != 1 || len(h.started) != 1 {
		t.Fatalf("restart %v stopped=%d started=%v", err, h.stopped, h.started)
	}
}

// ---- starting from a non-interactive session (e.g. Win32-OpenSSH) ----

// A process started from an sshd session dies with it; outside the console
// session the agent is started in the user's desktop session through a
// one-time scheduled task running the Run-key command line.
func winOutsideConsole(t *testing.T) (*fakeWin, *Windows) {
	t.Helper()
	h := newFakeWin()
	h.inConsole = false
	h.exists[`C:\Tools\silo\silo-agentw.exe`] = true
	return h, &Windows{Spec: winSpec(), Hooks: h, Sleep: func(time.Duration) {}}
}

func checkScheduledStart(t *testing.T, h *fakeWin, wantTR string) string {
	t.Helper()
	if len(h.started) != 0 {
		t.Fatalf("started detached from a non-console session: %v", h.started)
	}
	if len(h.schtasks) != 3 {
		t.Fatalf("schtasks calls %v", h.schtasks)
	}
	create, run, del := h.schtasks[0], h.schtasks[1], h.schtasks[2]
	if len(create) < 3 || create[0] != "/Create" || create[1] != "/TN" {
		t.Fatalf("create %v", create)
	}
	name := create[2]
	if !strings.HasPrefix(name, "SiloAgentStart-") {
		t.Fatalf("task name %q", name)
	}
	want := []string{"/Create", "/TN", name, "/TR", wantTR, "/SC", "ONCE", "/ST", "23:59", "/IT", "/F"}
	if strings.Join(create, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("create %q\nwant   %q", create, want)
	}
	if strings.Join(run, " ") != "/Run /TN "+name || strings.Join(del, " ") != "/Delete /TN "+name+" /F" {
		t.Fatalf("run %v delete %v", run, del)
	}
	return name
}

func TestWindowsRestartOutsideConsoleUsesScheduledTask(t *testing.T) {
	h, w := winOutsideConsole(t)
	// The exact Run-key command line, even one written by an older version.
	runValue := `C:\Tools\silo\silo-agentw.exe run --log-file C:\Users\L\AppData\Local\silo\agent.log`
	h.run[RunValueName] = runValue
	h.running = true
	var out bytes.Buffer
	if err := w.Restart(context.Background(), &out); err != nil {
		t.Fatal(err)
	}
	if h.stopped != 1 || !h.running {
		t.Fatalf("stopped=%d running=%v", h.stopped, h.running)
	}
	first := checkScheduledStart(t, h, runValue)

	// Each start uses a fresh task name.
	h.schtasks = nil
	if err := w.Restart(context.Background(), &out); err != nil {
		t.Fatal(err)
	}
	if second := checkScheduledStart(t, h, runValue); second == first {
		t.Fatalf("task name reused: %s", second)
	}
}

func TestWindowsRestartOutsideConsoleWithoutRunValue(t *testing.T) {
	h, w := winOutsideConsole(t)
	if err := w.Restart(context.Background(), &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	checkScheduledStart(t, h, `C:\Tools\silo\silo-agentw.exe start --log-file C:\Users\L\AppData\Local\silo\agent.log`)
}

func TestWindowsRestartNobodySignedIn(t *testing.T) {
	h, w := winOutsideConsole(t)
	h.signedIn = false
	h.run[RunValueName] = "cmd"
	h.running = true
	err := w.Restart(context.Background(), &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "sign in") || !strings.Contains(err.Error(), "silo-agent start") {
		t.Fatalf("got %v", err)
	}
	// The running agent is left alone: nothing could replace it.
	if h.stopped != 0 || len(h.schtasks) != 0 || len(h.started) != 0 {
		t.Fatalf("stopped=%d schtasks=%v started=%v", h.stopped, h.schtasks, h.started)
	}
}

func TestWindowsInstallOutsideConsole(t *testing.T) {
	h, w := winOutsideConsole(t)
	var out bytes.Buffer
	if err := w.Install(context.Background(), &out); err != nil {
		t.Fatal(err)
	}
	checkScheduledStart(t, h, h.run[RunValueName])

	// Nobody signed in: auto-start is set up, the agent starts at sign-in.
	h, w = winOutsideConsole(t)
	h.signedIn = false
	out.Reset()
	if err := w.Install(context.Background(), &out); err != nil {
		t.Fatal(err)
	}
	if _, ok := h.run[RunValueName]; !ok || len(h.schtasks) != 0 || len(h.started) != 0 || !strings.Contains(out.String(), "sign in") {
		t.Fatalf("run=%v schtasks=%v out=%s", h.run, h.schtasks, out.String())
	}
}

func TestWindowsScheduledStartFailures(t *testing.T) {
	t.Run("schtasks /Run fails", func(t *testing.T) {
		h, w := winOutsideConsole(t)
		h.schtaskErr = map[string]error{"/Run": errors.New("access denied")}
		if err := w.Restart(context.Background(), &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "access denied") {
			t.Fatalf("got %v", err)
		}
		if last := h.schtasks[len(h.schtasks)-1]; last[0] != "/Delete" {
			t.Fatalf("task not deleted: %v", h.schtasks)
		}
	})
	t.Run("schtasks /Create fails", func(t *testing.T) {
		h, w := winOutsideConsole(t)
		h.schtaskErr = map[string]error{"/Create": errors.New("bad time")}
		if err := w.Restart(context.Background(), &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "bad time") {
			t.Fatalf("got %v", err)
		}
		if len(h.schtasks) != 1 {
			t.Fatalf("%v", h.schtasks)
		}
	})
	t.Run("agent never answers", func(t *testing.T) {
		h, w := winOutsideConsole(t)
		h.taskStarts = false
		if err := w.Restart(context.Background(), &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "does not answer") {
			t.Fatalf("got %v", err)
		}
		if last := h.schtasks[len(h.schtasks)-1]; last[0] != "/Delete" {
			t.Fatalf("task not deleted: %v", h.schtasks)
		}
	})
	t.Run("command line over the schtasks limit", func(t *testing.T) {
		h, w := winOutsideConsole(t)
		h.run[RunValueName] = `C:\` + strings.Repeat("x", 300) + `\silo-agentw.exe start`
		if err := w.Restart(context.Background(), &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "261") {
			t.Fatalf("got %v", err)
		}
		if len(h.schtasks) != 0 {
			t.Fatalf("%v", h.schtasks)
		}
	})
}

// ---- caveats found in the autostart review ----

// Homebrew installs into a versioned Cellar dir that `brew upgrade` + cleanup
// delete; the LaunchAgent / unit must point at the stable opt symlink.
func TestStableExecutableHomebrew(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	prefix, _ := filepath.EvalSymlinks(t.TempDir()) // macOS: /var -> /private/var
	cellarBin := filepath.Join(prefix, "Cellar", "silo-agent", "1.2.0", "bin")
	_ = os.MkdirAll(cellarBin, 0o755)
	exe := filepath.Join(cellarBin, "silo-agent")
	_ = os.WriteFile(exe, []byte("bin"), 0o755)
	_ = os.MkdirAll(filepath.Join(prefix, "opt"), 0o755)
	if err := os.Symlink(filepath.Join("..", "Cellar", "silo-agent", "1.2.0"), filepath.Join(prefix, "opt", "silo-agent")); err != nil {
		t.Fatal(err)
	}
	resolved, _ := filepath.EvalSymlinks(exe)
	want := filepath.Join(prefix, "opt", "silo-agent", "bin", "silo-agent")
	if got := StableExecutable(resolved); got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
	// No opt link (or one pointing at another version): keep the real path.
	_ = os.Remove(filepath.Join(prefix, "opt", "silo-agent"))
	if got := StableExecutable(resolved); got != resolved {
		t.Fatalf("without opt link: %s", got)
	}
	for _, p := range []string{"/usr/local/bin/silo-agent", "/home/me/.local/bin/silo-agent"} {
		if got := StableExecutable(p); got != p {
			t.Fatalf("%s -> %s", p, got)
		}
	}
}

// Re-running `service install` (new flags, new binary) must restart a unit
// that is already active; `enable --now` alone leaves the old process.
func TestSystemdReinstallRestarts(t *testing.T) {
	r := &fakeRunner{}
	s := &Systemd{Spec: Spec{Exe: "/usr/bin/silo-agent"}, ConfigHome: t.TempDir(), Runner: r}
	if err := s.Install(context.Background(), &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if !r.has("systemctl --user enable "+UnitName) || !r.has("systemctl --user restart "+UnitName) {
		t.Fatalf("calls %v", r.calls)
	}
}

func TestSystemdInstallHints(t *testing.T) {
	for _, tc := range []struct {
		name string
		out  string
		err  error
		hint string
	}{
		{"no user bus", "Failed to connect to bus: No medium found", errors.New("exit 1"), "enable-linger"},
		{"no systemd", "", &os.PathError{Op: "exec", Path: "systemctl", Err: os.ErrNotExist}, "no systemd"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &fakeRunner{respond: func(string) ([]byte, error) { return []byte(tc.out), tc.err }}
			s := &Systemd{Spec: Spec{Exe: "/usr/bin/silo-agent"}, ConfigHome: t.TempDir(), Runner: r}
			err := s.Install(context.Background(), &bytes.Buffer{})
			if err == nil || !strings.Contains(err.Error(), tc.hint) {
				t.Fatalf("got %v, want hint %q", err, tc.hint)
			}
		})
	}
}

// macOS 13+ lets the user switch off background items; bootstrap then keeps
// failing with EIO. Over SSH there is no gui/<uid> domain at all.
func TestLaunchdBootstrapFailureHint(t *testing.T) {
	r := &fakeRunner{respond: func(cmd string) ([]byte, error) {
		if strings.HasPrefix(cmd, "launchctl bootstrap") {
			return []byte("Bootstrap failed: 5: Input/output error"), errors.New("exit 5")
		}
		return nil, nil
	}}
	err := newLaunchd(t, r).Install(context.Background(), &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "Login Items") || !strings.Contains(err.Error(), "SSH") {
		t.Fatalf("got %v", err)
	}
}

// Task Manager's Startup tab can disable the Run value without deleting it;
// status and install must say so instead of claiming it will start.
func TestWindowsStartupDisabledInTaskManager(t *testing.T) {
	h := newFakeWin()
	h.exists[`C:\Tools\silo\silo-agentw.exe`] = true
	h.approved = map[string]bool{RunValueName: false}
	w := &Windows{Spec: winSpec(), Hooks: h}
	var out bytes.Buffer
	if err := w.Install(context.Background(), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Startup apps") {
		t.Fatalf("install: %s", out.String())
	}
	out.Reset()
	_ = w.Status(context.Background(), &out)
	if !strings.Contains(out.String(), "disabled") {
		t.Fatalf("status: %s", out.String())
	}
	h.approved[RunValueName] = true
	out.Reset()
	_ = w.Status(context.Background(), &out)
	if strings.Contains(out.String(), "disabled") {
		t.Fatalf("status when enabled: %s", out.String())
	}
}

func TestInstalled(t *testing.T) {
	l := newLaunchd(t, &fakeRunner{})
	sd := &Systemd{Spec: Spec{Exe: "/usr/bin/silo-agent"}, ConfigHome: t.TempDir(), Runner: &fakeRunner{}}
	h := newFakeWin()
	w := &Windows{Spec: winSpec(), Hooks: h}
	if l.Installed() || sd.Installed() || w.Installed() {
		t.Fatal("installed before install")
	}
	_ = l.Install(context.Background(), &bytes.Buffer{})
	_ = sd.Install(context.Background(), &bytes.Buffer{})
	_ = w.Install(context.Background(), &bytes.Buffer{})
	if !l.Installed() || !sd.Installed() || !w.Installed() {
		t.Fatal("not installed after install")
	}
}
