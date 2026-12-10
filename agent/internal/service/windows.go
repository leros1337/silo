package service

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// WinHooks are the Windows OS operations (registry, processes, pipe), real in
// hooks_windows.go and faked in tests.
type WinHooks interface {
	SetRunValue(name, cmd string) error
	DeleteRunValue(name string) error
	GetRunValue(name string) (string, bool, error)
	GetUserEnv(name string) (string, bool, error)
	SetUserEnv(name, value string) error
	DeleteUserEnv(name string) error
	BroadcastEnvChange()
	FileExists(path string) bool
	AgentRunning() bool
	// StartupApproved reads Task Manager's Startup apps switch for a Run
	// value: enabled, and whether an entry exists at all (none = enabled).
	StartupApproved(name string) (enabled, known bool)
	StopAgent() error
	StartDetached(exe string, args []string) error
	// SessionState reports whether this process runs in the active console
	// session, and whether this user is signed in interactively at all.
	// Win32-OpenSSH runs sessions elsewhere (session 0), and processes it
	// starts die when the SSH connection ends.
	SessionState() (inConsole, signedIn bool)
	// Schtasks runs schtasks.exe and returns its combined output.
	Schtasks(args ...string) ([]byte, error)
}

// Windows manages HKCU\...\Run\SiloAgent (no admin rights needed).
type Windows struct {
	Spec  Spec
	Hooks WinHooks
	Sleep func(time.Duration) // default time.Sleep
}

func (w *Windows) sleep(d time.Duration) {
	if w.Sleep != nil {
		w.Sleep(d)
		return
	}
	time.Sleep(d)
}

// ErrNotSignedIn means nobody (or not this user) is signed in on the PC, so
// there is no desktop session for the agent to live in.
var ErrNotSignedIn = errors.New("you are not signed in on this PC, so the agent has no desktop session to run in " +
	"(one started from this SSH session would stop when it ends): sign in on the PC, where it starts at sign-in, " +
	"or keep `silo-agent start` running")

// maxTaskRun is the longest /TR command line schtasks accepts.
const maxTaskRun = 261

// startAgent starts the agent so that it outlives this process: detached when
// this process is in the console session, otherwise in the user's desktop
// session through a one-time scheduled task running the Run-key command line.
func (w *Windows) startAgent(exe string) error {
	inConsole, signedIn := w.Hooks.SessionState()
	if inConsole {
		return w.Hooks.StartDetached(exe, Args(w.Spec))
	}
	if !signedIn {
		return ErrNotSignedIn
	}
	cmd := WindowsRunValue(exe, Args(w.Spec))
	if v, ok, err := w.Hooks.GetRunValue(RunValueName); err == nil && ok && v != "" {
		cmd = v
	}
	if len(cmd) > maxTaskRun {
		return fmt.Errorf("service: cannot start the agent in your desktop session: its command line is %d characters, over the %d schtasks accepts; sign in on the PC or run `silo-agent start` there", len(cmd), maxTaskRun)
	}
	var b [6]byte
	_, _ = rand.Read(b[:])
	name := "SiloAgentStart-" + hex.EncodeToString(b[:])
	if out, err := w.Hooks.Schtasks("/Create", "/TN", name, "/TR", cmd, "/SC", "ONCE", "/ST", "23:59", "/IT", "/F"); err != nil {
		return cmdError("schtasks /Create", out, err)
	}
	defer func() { _, _ = w.Hooks.Schtasks("/Delete", "/TN", name, "/F") }()
	if out, err := w.Hooks.Schtasks("/Run", "/TN", name); err != nil {
		return cmdError("schtasks /Run", out, err)
	}
	for i := 0; i < 50 && !w.Hooks.AgentRunning(); i++ {
		w.sleep(200 * time.Millisecond)
	}
	if !w.Hooks.AgentRunning() {
		return fmt.Errorf("service: started the agent in your desktop session, but it does not answer on %s; see %s", w.Spec.Pipe, w.Spec.LogFile)
	}
	return nil
}

// runExe picks silo-agentw.exe (GUI subsystem, no console) next to the
// binary, falling back to the console binary.
func (w *Windows) runExe() (string, bool) {
	exe := w.Spec.Exe
	dir := ""
	if i := strings.LastIndexAny(exe, `\/`); i >= 0 {
		dir = exe[:i+1]
	}
	gui := dir + "silo-agentw.exe"
	if w.Hooks.FileExists(gui) {
		return gui, true
	}
	return exe, false
}

func (w *Windows) Installed() bool {
	_, ok, err := w.Hooks.GetRunValue(RunValueName)
	return err == nil && ok
}

func (w *Windows) Install(ctx context.Context, out io.Writer) error {
	if err := CheckExecutable(w.Spec.Exe); err != nil {
		return err
	}
	exe, gui := w.runExe()
	if !gui {
		fmt.Fprintf(out, "warning: silo-agentw.exe not found next to %s; using it instead, so a console window will stay open\n"+
			"         (build silo-agentw.exe with -ldflags -H=windowsgui; see agent/Makefile)\n", w.Spec.Exe)
	}
	cmd := WindowsRunValue(exe, Args(w.Spec))
	if err := w.Hooks.SetRunValue(RunValueName, cmd); err != nil {
		return fmt.Errorf("service: writing HKCU Run value: %w", err)
	}
	fmt.Fprintf(out, "Installed auto-start (HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\%s):\n  %s\n", RunValueName, cmd)
	if on, known := w.Hooks.StartupApproved(RunValueName); known && !on {
		fmt.Fprintf(out, "warning: %s is disabled in Task Manager › Startup apps (or Settings › Apps › Startup); enable it there or it will not start at login\n", RunValueName)
	}
	if w.Spec.SetEnv {
		if err := w.Hooks.SetUserEnv(envVar, w.Spec.Pipe); err != nil {
			return fmt.Errorf("service: setting user SSH_AUTH_SOCK: %w", err)
		}
		w.Hooks.BroadcastEnvChange()
		fmt.Fprintf(out, "Set user environment SSH_AUTH_SOCK=%s (new terminals and apps pick it up)\n", w.Spec.Pipe)
	}
	if w.Hooks.AgentRunning() {
		fmt.Fprintf(out, "The agent is already running on %s\n", w.Spec.Pipe)
		return nil
	}
	if err := w.startAgent(exe); errors.Is(err, ErrNotSignedIn) {
		fmt.Fprintf(out, "Not started now: you are not signed in on this PC. It starts when you sign in (or keep `silo-agent start` running)\n")
		return nil
	} else if err != nil {
		return fmt.Errorf("service: starting the agent: %w", err)
	}
	fmt.Fprintf(out, "Started the agent in the background\n")
	return nil
}

func (w *Windows) Uninstall(_ context.Context, out io.Writer) error {
	if err := w.Hooks.DeleteRunValue(RunValueName); err != nil {
		return fmt.Errorf("service: removing HKCU Run value: %w", err)
	}
	if v, ok, err := w.Hooks.GetUserEnv(envVar); err == nil && ok && v == w.Spec.Pipe {
		if err := w.Hooks.DeleteUserEnv(envVar); err == nil {
			w.Hooks.BroadcastEnvChange()
			fmt.Fprintf(out, "Removed user environment SSH_AUTH_SOCK\n")
		}
	}
	if w.Hooks.AgentRunning() {
		if err := w.Hooks.StopAgent(); err != nil {
			fmt.Fprintf(out, "warning: could not stop the running agent: %v\n", err)
		} else {
			fmt.Fprintf(out, "Stopped the running agent\n")
		}
	}
	fmt.Fprintf(out, "Uninstalled auto-start\n")
	return nil
}

func (w *Windows) Restart(_ context.Context, out io.Writer) error {
	// Nothing could start a new agent: keep the running one.
	if inConsole, signedIn := w.Hooks.SessionState(); !inConsole && !signedIn {
		return ErrNotSignedIn
	}
	if w.Hooks.AgentRunning() {
		if err := w.Hooks.StopAgent(); err != nil {
			return fmt.Errorf("service: stopping the agent: %w", err)
		}
		for i := 0; i < 50 && w.Hooks.AgentRunning(); i++ {
			w.sleep(100 * time.Millisecond)
		}
	}
	exe, _ := w.runExe()
	if err := w.startAgent(exe); err != nil {
		return fmt.Errorf("service: starting the agent: %w", err)
	}
	fmt.Fprintf(out, "Restarted the agent\n")
	return nil
}

func (w *Windows) Status(_ context.Context, out io.Writer) error {
	if v, ok, err := w.Hooks.GetRunValue(RunValueName); err == nil && ok {
		state := "installed"
		if on, known := w.Hooks.StartupApproved(RunValueName); known && !on {
			state = "installed but disabled in Task Manager › Startup apps"
		}
		fmt.Fprintf(out, "Auto-start: %s\n  %s\n", state, v)
	} else {
		fmt.Fprintf(out, "Auto-start: not installed\n")
	}
	if w.Hooks.AgentRunning() {
		fmt.Fprintf(out, "Agent:      answering on %s\n", w.Spec.Pipe)
	} else {
		fmt.Fprintf(out, "Agent:      not answering on %s\n", w.Spec.Pipe)
	}
	if v, ok, err := w.Hooks.GetUserEnv(envVar); err == nil && ok {
		fmt.Fprintf(out, "SSH_AUTH_SOCK (user): %s\n", v)
	}
	return nil
}
