package main

import (
	"os"
	"path/filepath"
	"runtime"

	"github.com/leros1337/silo/agent/internal/service"
	"github.com/leros1337/silo/agent/internal/update"
	"github.com/leros1337/silo/agent/internal/userpath"
)

const pathUsage = "usage: silo-agent path install | uninstall | status  [--dir DIR]"

func cmdPath(e *env, args []string) error {
	if len(args) == 0 {
		return usageError{pathUsage}
	}
	sub := args[0]
	fs := newFlags(e, "path "+sub)
	dir := fs.String("dir", "", "Windows: folder to add to the user PATH (default: this binary's folder); "+
		"elsewhere: bin directory for the link (default ~/.local/bin)")
	if err := parse(fs, args[1:]); err != nil {
		return err
	}
	switch sub {
	case "install", "uninstall", "status":
	default:
		return usageError{pathUsage}
	}
	exe, err := service.ResolveExecutable()
	if err != nil && sub == "install" {
		return err
	}
	// The package-manager check needs the real location: ResolveExecutable
	// turns a Homebrew Cellar path into the opt path.
	raw := exe
	if p, err := os.Executable(); err == nil {
		if r, err := filepath.EvalSymlinks(p); err == nil {
			raw = r
		}
	}
	managed := update.ManagedBy(raw)

	if runtime.GOOS == "windows" {
		d := *dir
		if d == "" {
			d = filepath.Dir(exe)
		}
		w := &userpath.Windows{Dir: d, Reg: userpath.UserRegistry{}, Getenv: os.Getenv, ManagedBy: managed}
		switch sub {
		case "install":
			return w.Install(e.stdout)
		case "uninstall":
			return w.Uninstall(e.stdout)
		default:
			return w.Status(e.stdout)
		}
	}

	bin := *dir
	if bin == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		bin = filepath.Join(home, ".local", "bin")
	} else if bin, err = filepath.Abs(bin); err != nil {
		return err
	}
	u := &userpath.Unix{Exe: exe, BinDir: bin, PATH: os.Getenv("PATH"), ManagedBy: managed}
	switch sub {
	case "install":
		return u.Install(e.stdout)
	case "uninstall":
		return u.Uninstall(e.stdout)
	default:
		return u.Status(e.stdout)
	}
}
