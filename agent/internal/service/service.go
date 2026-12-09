// Package service installs silo-agent to start at login: a launchd
// LaunchAgent (macOS), an HKCU Run value (Windows, no admin) or a systemd
// user unit (Linux). File generation is pure; OS calls go through Runner /
// WinHooks so the logic is testable on any platform.
package service

import (
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/leros1337/silo/agent/internal/procattr"
)

const (
	Label        = "pro.neechan.silo.agent"
	UnitName     = "silo-agent.service"
	RunValueName = "SiloAgent"
	envVar       = "SSH_AUTH_SOCK"
)

// Manager is one platform's auto-start mechanism.
type Manager interface {
	Install(ctx context.Context, out io.Writer) error
	Uninstall(ctx context.Context, out io.Writer) error
	Status(ctx context.Context, out io.Writer) error
	Restart(ctx context.Context, out io.Writer) error
	// Installed reports whether auto-start is set up.
	Installed() bool
}

// Spec describes what to start.
type Spec struct {
	Exe     string // absolute path of the silo-agent binary
	Home    string // config dir, only when not the default (passed as --home)
	LogFile string // --log-file, empty for none (systemd uses the journal)
	SetEnv  bool   // export SSH_AUTH_SOCK to GUI apps
	Socket  string // unix agent socket (macOS SSH_AUTH_SOCK value)
	Pipe    string // Windows pipe name (Windows SSH_AUTH_SOCK value)
}

// Args is the argument list after the executable.
func Args(s Spec, extra ...string) []string {
	var a []string
	if s.Home != "" {
		a = append(a, "--home", s.Home)
	}
	a = append(a, "start")
	if s.LogFile != "" {
		a = append(a, "--log-file", s.LogFile)
	}
	return append(a, extra...)
}

// Runner runs a command and returns its combined output.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

// ExecRunner runs real commands.
type ExecRunner struct{}

func (ExecRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return procattr.HideConsole(exec.CommandContext(ctx, name, args...)).CombinedOutput()
}

// CheckExecutable refuses binaries built by `go run` (they live in a
// go-build temp dir that disappears).
func CheckExecutable(path string) error {
	for _, el := range strings.FieldsFunc(path, func(r rune) bool { return r == '/' || r == '\\' }) {
		if strings.HasPrefix(el, "go-build") {
			return fmt.Errorf("service: %s is a temporary `go run` binary; build or install silo-agent first (go build / go install ./cmd/silo-agent) and run `service install` from that binary", path)
		}
	}
	return nil
}

// ResolveExecutable returns the absolute path of this binary that auto-start
// should run: symlink-free, except that a Homebrew Cellar path becomes the
// stable opt path (see StableExecutable).
func ResolveExecutable() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return "", err
	}
	return StableExecutable(exe), CheckExecutable(exe)
}

// StableExecutable maps a Homebrew keg path, <prefix>/Cellar/<name>/<ver>/<rel>,
// to <prefix>/opt/<name>/<rel> when that opt symlink currently resolves to the
// same file. The versioned Cellar directory is deleted by `brew upgrade` /
// `brew cleanup`, which would leave the LaunchAgent or systemd unit pointing
// at a missing binary; the opt link always follows the installed version.
func StableExecutable(resolved string) string {
	dir, rest := resolved, []string{}
	for {
		parent := filepath.Dir(dir)
		if parent == dir {
			return resolved
		}
		if filepath.Base(parent) == "Cellar" && len(rest) >= 2 {
			// dir = <prefix>/Cellar/<name>; rest = [<ver>, <rel>...]
			name := filepath.Base(dir)
			opt := filepath.Join(append([]string{filepath.Dir(parent), "opt", name}, rest[1:]...)...)
			if got, err := filepath.EvalSymlinks(opt); err == nil && got == resolved {
				return opt
			}
			return resolved
		}
		rest = append([]string{filepath.Base(dir)}, rest...)
		dir = parent
	}
}

func cmdError(what string, out []byte, err error) error {
	if msg := strings.TrimSpace(string(out)); msg != "" {
		return fmt.Errorf("%s: %w: %s", what, err, msg)
	}
	return fmt.Errorf("%s: %w", what, err)
}

// ---- generators ----

func xmlString(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return "<string>" + b.String() + "</string>"
}

// LaunchdPlist renders the LaunchAgent.
func LaunchdPlist(s Spec, stderrPath string) []byte {
	var extra []string
	if s.SetEnv {
		extra = append(extra, "--launchd-setenv")
	}
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	` + xmlString(Label) + `
	<key>ProgramArguments</key>
	<array>
`)
	for _, a := range append([]string{s.Exe}, Args(s, extra...)...) {
		b.WriteString("\t\t" + xmlString(a) + "\n")
	}
	b.WriteString(`	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<dict>
		<key>SuccessfulExit</key>
		<false/>
	</dict>
	<key>ThrottleInterval</key>
	<integer>10</integer>
	<key>ProcessType</key>
	<string>Interactive</string>
`)
	if stderrPath != "" {
		b.WriteString("\t<key>StandardErrorPath</key>\n\t" + xmlString(stderrPath) + "\n")
	}
	b.WriteString("</dict>\n</plist>\n")
	return []byte(b.String())
}

// systemdQuote quotes one ExecStart word.
func systemdQuote(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "%", "%%", "$", "$$")
	return `"` + r.Replace(s) + `"`
}

// SystemdUnit renders the user unit.
func SystemdUnit(s Spec) []byte {
	words := []string{systemdQuote(s.Exe)}
	for _, a := range Args(s) {
		words = append(words, systemdQuote(a))
	}
	return []byte(`[Unit]
Description=Silo SSH agent (keys in your iPhone's Secure Enclave)

[Service]
Type=simple
ExecStart=` + strings.Join(words, " ") + `
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
`)
}

// windowsQuote escapes one argument with the CommandLineToArgvW rules (the
// same algorithm as syscall.EscapeArg).
func windowsQuote(s string) string {
	if s == "" {
		return `""`
	}
	if !strings.ContainsAny(s, " \t\"") {
		return s
	}
	var b strings.Builder
	b.WriteByte('"')
	slashes := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '\\':
			slashes++
		case '"':
			b.WriteString(strings.Repeat(`\`, slashes+1))
			slashes = 0
		default:
			slashes = 0
		}
		b.WriteByte(c)
	}
	b.WriteString(strings.Repeat(`\`, slashes))
	b.WriteByte('"')
	return b.String()
}

// WindowsRunValue renders the HKCU Run command line.
func WindowsRunValue(exe string, args []string) string {
	parts := []string{windowsQuote(exe)}
	for _, a := range args {
		parts = append(parts, windowsQuote(a))
	}
	return strings.Join(parts, " ")
}
