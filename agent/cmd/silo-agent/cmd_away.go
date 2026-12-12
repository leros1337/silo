package main

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/leros1337/silo/agent/internal/away"
	"github.com/leros1337/silo/agent/internal/config"
	"github.com/leros1337/silo/agent/internal/service"
)

// Replaced in tests.
var (
	awayCheck      = away.Check
	selfExecutable = stableSelf
)

// stableSelf is this binary's path for other programs to start: Homebrew's
// opt link rather than the versioned Cellar; on Windows the path it was
// started by (winget's Links\ entry stays put across upgrades) and the
// console build.
func stableSelf() (string, error) {
	if runtime.GOOS != "windows" {
		return service.ResolveExecutable()
	}
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if strings.EqualFold(filepath.Base(exe), "silo-agentw.exe") {
		exe = filepath.Join(filepath.Dir(exe), "silo-agent.exe")
	}
	return exe, service.CheckExecutable(exe)
}

// cmdAway exits 0 when the user is away from this computer and silo-agent
// runs, 1 otherwise. ssh's `Match exec` runs it (ssh-config install
// --when-away), so it stays quiet unless -v.
func cmdAway(e *env, args []string) error {
	fs := newFlags(e, "away")
	idle := fs.Duration("idle", 0, "no input this long counts as away (default: away_idle in config.json, 60s)")
	verbose := fs.Bool("v", false, "say why")
	if err := parse(fs, args); err != nil {
		return err
	}
	cfg, err := config.Load(e.dir)
	if err != nil {
		return err
	}
	threshold := cfg.AwayThreshold()
	if *idle > 0 {
		threshold = *idle
	}
	s := awayCheck(cfg.AgentAddress(), threshold)
	if *verbose {
		e.printf("%s (threshold %s)\n", s, threshold)
	}
	if !s.Away {
		return exitCode(1)
	}
	return nil
}

// selfCommand is how other programs (ssh's Match exec, git) should start this
// binary (see stableSelf), plus --home when the config directory is not the
// default one.
func (e *env) selfCommand() (exe string, home string, err error) {
	if exe, err = selfExecutable(); err != nil {
		return "", "", err
	}
	if def, derr := config.DefaultDir(); derr != nil || filepath.Clean(def) != filepath.Clean(e.dir) {
		home = e.dir
	}
	return exe, home, nil
}

// awayCommand renders `<exe> [--home DIR] away` for the shell ssh runs Match
// exec with: /bin/sh on unix. Windows' OpenSSH hangs on a quoted command, so
// there paths go unquoted, with forward slashes, and spaces are avoided with
// 8.3 short names.
func awayCommand(goos, exe, home string) (string, error) {
	q := func(s string) (string, error) { return shQuote(s), nil }
	if goos == "windows" {
		q = func(s string) (string, error) {
			if strings.ContainsAny(s, " ") {
				s = shortPath(s)
			}
			s = strings.ReplaceAll(s, `\`, "/")
			if strings.ContainsAny(s, " \"&()^%!<>|") {
				return "", fmt.Errorf("%s: Windows' ssh cannot run a path with spaces or & ( ) ^ %% ! < > | in Match exec, and this volume has no 8.3 short name for it; move silo-agent (or the config directory) to a folder without them", s)
			}
			return s, nil
		}
	}
	cmd, err := q(exe)
	if err != nil {
		return "", err
	}
	if home != "" {
		h, err := q(home)
		if err != nil {
			return "", err
		}
		cmd += " --home " + h
	}
	return cmd + " away", nil
}

// programArg renders a program path for a `git config` line in the user's
// shell: double quotes on Windows (cmd and PowerShell), sh quoting elsewhere.
func programArg(goos, p string) string {
	if goos == "windows" {
		p = strings.ReplaceAll(p, `\`, "/")
		if strings.ContainsAny(p, " &()^%") {
			return `"` + p + `"`
		}
		return p
	}
	return shQuote(p)
}

// shQuote quotes for /bin/sh only when needed.
func shQuote(s string) string {
	safe := s != "" && strings.IndexFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("/._-+:@,=", r))
	}) < 0
	if safe {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
