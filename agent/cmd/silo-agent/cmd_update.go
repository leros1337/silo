package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/leros1337/silo/agent/internal/procattr"
	"github.com/leros1337/silo/agent/internal/service"
	"github.com/leros1337/silo/agent/internal/update"
)

const wingetID = "leros1337.SiloAgent"

// Replaced in tests.
var (
	newUpdateClient    = update.NewClient
	updateExecutable   = service.ResolveExecutable
	updateGOOS         = runtime.GOOS
	checkNewBinary     = runVersionCheck
	restartAfterUpdate = restartSystemdUnit
)

func packageManagerHint(goos string) string {
	switch goos {
	case "darwin":
		return "brew upgrade silo-agent"
	case "windows":
		return "winget upgrade " + wingetID
	}
	return ""
}

func cmdUpdate(e *env, args []string) error {
	fs := newFlags(e, "update")
	check := fs.Bool("check", false, "only report whether a newer release exists")
	want := fs.String("version", "", "install this release (e.g. 1.2.3) instead of the latest")
	pre := fs.Bool("pre", false, "consider prereleases")
	yes := fs.Bool("yes", false, "do not ask for confirmation")
	force := fs.Bool("force", false, "allow a downgrade, a reinstall, or replacing a development build")
	noRestart := fs.Bool("no-restart", false, "do not restart the systemd user service afterwards")
	if err := parse(fs, args); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	client, err := newUpdateClient("silo-agent/" + version)
	if err != nil {
		return err
	}
	var rel update.Release
	if *want != "" {
		rel, err = client.ByTag(ctx, *want)
	} else {
		rel, err = client.Latest(ctx, *pre)
	}
	if err != nil {
		return err
	}
	cur, curOK := update.ParseVersion(version)

	if *check {
		e.printf("installed: %s\nlatest:    %s (%s)\n", version, rel.Version, rel.Tag)
		switch {
		case curOK && update.Compare(rel.Version, cur) <= 0:
			e.printf("silo-agent is up to date\n")
		case updateGOOS == "linux":
			e.printf("update available: run `silo-agent update`\n")
		default:
			e.printf("update available: run `%s`\n", packageManagerHint(updateGOOS))
		}
		return nil
	}

	if hint := packageManagerHint(updateGOOS); hint != "" {
		return fmt.Errorf("self-update is only for Linux; update with `%s`", hint)
	}
	exe, err := updateExecutable()
	if err != nil {
		return err
	}
	if pm := update.ManagedBy(exe); pm != "" {
		cmd := map[string]string{"Homebrew": "brew upgrade silo-agent", "Nix": "your Nix configuration", "winget": "winget upgrade " + wingetID}[pm]
		return fmt.Errorf("%s is managed by %s; update with `%s`", exe, pm, cmd)
	}
	switch {
	case !curOK && !*force:
		return fmt.Errorf("this is a development build (version %q); pass --force to replace it with %s", version, rel.Version)
	case curOK && update.Compare(rel.Version, cur) == 0 && !*force:
		e.printf("silo-agent %s is up to date\n", cur)
		return nil
	case curOK && update.Compare(rel.Version, cur) < 0 && !*force:
		if *want == "" {
			e.printf("silo-agent %s is newer than the latest release %s\n", cur, rel.Version)
			return nil
		}
		return fmt.Errorf("%s is older than the installed %s; pass --force to downgrade", rel.Version, cur)
	}

	if !*yes {
		if !e.isTTY {
			return usageError{"refusing to update without a terminal; pass --yes"}
		}
		fmt.Fprintf(e.stdout, "Replace %s (%s) with %s? [y/N] ", exe, version, rel.Version)
		line, _ := bufio.NewReader(e.stdin).ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
			return errors.New("update cancelled")
		}
	}

	e.printf("Downloading %s %s/%s and checking its signature...\n", rel.Tag, updateGOOS, runtime.GOARCH)
	bin, err := client.Fetch(ctx, rel, updateGOOS, runtime.GOARCH)
	if err != nil {
		return err
	}
	if err := update.ReplaceExecutable(exe, bin, func(tmp string) error { return checkNewBinary(tmp, rel.Version) }); err != nil {
		return err
	}
	e.printf("Updated %s to %s\n", exe, rel.Version)

	if *noRestart {
		e.printf("Restart the agent to use it: silo-agent service restart\n")
		return nil
	}
	if err := restartAfterUpdate(ctx, e.stdout); err != nil {
		fmt.Fprintf(e.stderr, "warning: %v\n", err)
		e.printf("Restart the agent yourself to use the new version\n")
	}
	return nil
}

// runVersionCheck runs `<tmp> version` and expects the release version, so a
// wrong-architecture or truncated binary never goes live.
func runVersionCheck(path string, want update.Version) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := procattr.HideConsole(exec.CommandContext(ctx, path, "version")).Output()
	if err != nil {
		return fmt.Errorf("running it: %w", err)
	}
	f := strings.Fields(string(out))
	if len(f) < 2 || f[0] != "silo-agent" {
		return fmt.Errorf("unexpected output %q", strings.TrimSpace(string(out)))
	}
	if got, ok := update.ParseVersion(f[1]); !ok || update.Compare(got, want) != 0 {
		return fmt.Errorf("it reports version %q, want %s", f[1], want)
	}
	return nil
}

// restartSystemdUnit restarts the systemd user unit when `service install`
// set one up; otherwise it says how to pick up the new binary.
func restartSystemdUnit(ctx context.Context, out io.Writer) error {
	if os.Geteuid() == 0 && os.Getenv("SUDO_USER") != "" {
		fmt.Fprintf(out, "Ran as root via sudo: as %s, run `silo-agent service restart`\n", os.Getenv("SUDO_USER"))
		return nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	cfgHome := os.Getenv("XDG_CONFIG_HOME")
	if cfgHome == "" {
		cfgHome = filepath.Join(home, ".config")
	}
	s := &service.Systemd{ConfigHome: cfgHome, Runner: service.ExecRunner{}}
	if _, err := os.Stat(s.UnitPath()); err != nil {
		fmt.Fprintf(out, "No systemd user unit installed: restart any running `silo-agent start` to use the new version\n")
		return nil
	}
	return s.Restart(ctx, out)
}
