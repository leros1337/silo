package service

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Launchd manages ~/Library/LaunchAgents/<Label>.plist.
type Launchd struct {
	Spec     Spec
	UserHome string
	UID      int
	Runner   Runner
	Sleep    func(time.Duration) // default time.Sleep
}

func (l *Launchd) PlistPath() string {
	return filepath.Join(l.UserHome, "Library", "LaunchAgents", Label+".plist")
}

func (l *Launchd) Installed() bool { _, err := os.Stat(l.PlistPath()); return err == nil }

func (l *Launchd) stderrPath() string {
	if l.Spec.LogFile == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(l.Spec.LogFile), "agent.stderr.log")
}

func (l *Launchd) domain() string  { return fmt.Sprintf("gui/%d", l.UID) }
func (l *Launchd) service() string { return l.domain() + "/" + Label }

func (l *Launchd) sleep(d time.Duration) {
	if l.Sleep != nil {
		l.Sleep(d)
		return
	}
	time.Sleep(d)
}

func (l *Launchd) Install(ctx context.Context, out io.Writer) error {
	if err := CheckExecutable(l.Spec.Exe); err != nil {
		return err
	}
	if l.Spec.LogFile != "" {
		if err := os.MkdirAll(filepath.Dir(l.Spec.LogFile), 0o700); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(filepath.Dir(l.PlistPath()), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(l.PlistPath(), LaunchdPlist(l.Spec, l.stderrPath()), 0o644); err != nil {
		return err
	}
	// Unload a previous version; "not loaded" errors are expected.
	_, _ = l.Runner.Run(ctx, "launchctl", "bootout", l.domain(), l.PlistPath())
	var lastOut []byte
	var lastErr error
	for range 5 { // bootout is asynchronous; bootstrap can briefly fail with EIO
		lastOut, lastErr = l.Runner.Run(ctx, "launchctl", "bootstrap", l.domain(), l.PlistPath())
		if lastErr == nil {
			fmt.Fprintf(out, "Installed and started LaunchAgent %s\n  plist: %s\n", Label, l.PlistPath())
			if l.Spec.LogFile != "" {
				fmt.Fprintf(out, "  log:   %s\n", l.Spec.LogFile)
			}
			if l.Spec.SetEnv {
				fmt.Fprintf(out, "  SSH_AUTH_SOCK=%s is exported to apps launched from now on (restart running GUI apps)\n", l.Spec.Socket)
			}
			return nil
		}
		l.sleep(500 * time.Millisecond)
	}
	return fmt.Errorf("%w\n  check System Settings › General › Login Items & Extensions: silo-agent must be allowed in the background.\n  Over SSH without a console login there is no gui/%d session; log in on the Mac first", cmdError("launchctl bootstrap", lastOut, lastErr), l.UID)
}

func (l *Launchd) Uninstall(ctx context.Context, out io.Writer) error {
	_, _ = l.Runner.Run(ctx, "launchctl", "bootout", l.service())
	if err := os.Remove(l.PlistPath()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if l.Spec.Socket != "" && LaunchdUnsetenvIfOurs(ctx, l.Runner, l.Spec.Socket) {
		fmt.Fprintf(out, "Removed SSH_AUTH_SOCK from the launchd environment\n")
	}
	fmt.Fprintf(out, "Uninstalled LaunchAgent %s\n", Label)
	return nil
}

func (l *Launchd) Restart(ctx context.Context, out io.Writer) error {
	if b, err := l.Runner.Run(ctx, "launchctl", "kickstart", "-k", l.service()); err != nil {
		return cmdError("launchctl kickstart", b, err)
	}
	fmt.Fprintf(out, "Restarted %s\n", Label)
	return nil
}

var (
	reState = regexp.MustCompile(`(?m)^\s*state = (\S+)`)
	rePID   = regexp.MustCompile(`(?m)^\s*pid = (\d+)`)
)

func (l *Launchd) Status(ctx context.Context, out io.Writer) error {
	if _, err := os.Stat(l.PlistPath()); err == nil {
		fmt.Fprintf(out, "LaunchAgent: installed (%s)\n", l.PlistPath())
	} else {
		fmt.Fprintf(out, "LaunchAgent: not installed\n")
	}
	b, err := l.Runner.Run(ctx, "launchctl", "print", l.service())
	if err != nil {
		fmt.Fprintf(out, "launchd:     not loaded\n")
		return nil
	}
	state := "loaded"
	if m := reState.FindSubmatch(b); m != nil {
		state = string(m[1])
	}
	if m := rePID.FindSubmatch(b); m != nil {
		state += " (pid " + string(m[1]) + ")"
	}
	fmt.Fprintf(out, "launchd:     %s\n", state)
	return nil
}

// LaunchdSetenv exports SSH_AUTH_SOCK to processes launchd starts from now on.
func LaunchdSetenv(ctx context.Context, r Runner, socket string) error {
	if b, err := r.Run(ctx, "launchctl", "setenv", envVar, socket); err != nil {
		return cmdError("launchctl setenv", b, err)
	}
	return nil
}

// LaunchdUnsetenvIfOurs removes SSH_AUTH_SOCK from launchd only when it still
// points at socket; it reports whether it did.
func LaunchdUnsetenvIfOurs(ctx context.Context, r Runner, socket string) bool {
	b, err := r.Run(ctx, "launchctl", "getenv", envVar)
	if err != nil || strings.TrimSpace(string(b)) != socket {
		return false
	}
	_, err = r.Run(ctx, "launchctl", "unsetenv", envVar)
	return err == nil
}
