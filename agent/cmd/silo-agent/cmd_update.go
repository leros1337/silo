package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/leros1337/silo/agent/internal/config"
	"github.com/leros1337/silo/agent/internal/procattr"
	"github.com/leros1337/silo/agent/internal/service"
	"github.com/leros1337/silo/agent/internal/update"
)

const (
	wingetID    = "leros1337.SiloAgent"
	brewFormula = "leros1337/tap/silo-agent"
)

// Replaced in tests.
var (
	newUpdateClient      = update.NewClient
	updateExecutable     = service.ResolveExecutable
	updateGOOS           = runtime.GOOS
	checkNewBinary       = runVersionCheck
	restartAfterUpdate   = restartLoginService
	updateServiceManager = loginServiceManager
	runPackageManager    = execPackageManager
	lookPath             = exec.LookPath
	updateOldDir         = defaultOldDir
)

// installKind names the package manager that owns exe ("Homebrew", "Nix",
// "winget") or "" for a plain install. A Homebrew binary is reported through
// its opt symlink, so the resolved path counts too.
func installKind(exe string) string {
	if pm := update.ManagedBy(exe); pm != "" {
		return pm
	}
	if real, err := filepath.EvalSymlinks(exe); err == nil {
		return update.ManagedBy(real)
	}
	return ""
}

func cmdUpdate(e *env, args []string) error {
	fs := newFlags(e, "update")
	check := fs.Bool("check", false, "only report whether a newer release exists")
	want := fs.String("version", "", "install this release (e.g. 1.2.3) instead of the latest")
	pre := fs.Bool("pre", false, "consider prereleases")
	yes := fs.Bool("yes", false, "do not ask for confirmation (and accept winget's agreements)")
	force := fs.Bool("force", false, "allow a downgrade, a reinstall, or replacing a development build")
	noRestart := fs.Bool("no-restart", false, "do not restart the agent's login service (launchd, systemd or the Windows Run entry) afterwards")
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
	exe, exeErr := updateExecutable()
	kind := ""
	if exeErr == nil {
		kind = installKind(exe)
	}

	if *check {
		e.printf("installed: %s\nlatest:    %s (%s)\n", version, rel.Version, rel.Tag)
		switch {
		case curOK && update.Compare(rel.Version, cur) <= 0:
			e.printf("silo-agent is up to date\n")
		case kind == "Nix":
			e.printf("update available: update silo-agent through your Nix configuration\n")
		default:
			e.printf("update available: run `silo-agent update`\n")
		}
		return nil
	}

	if exeErr != nil {
		return exeErr
	}
	if kind == "Nix" {
		return fmt.Errorf("%s is managed by Nix; update it through your Nix configuration", exe)
	}
	// Binaries a previous update moved aside (Windows), now that nothing
	// runs them, even when there is nothing to update.
	removeOldBinaries(oldBinaryDirs(exe)...)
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
	if err := packageManagerCanInstall(kind, rel, cur, curOK, *want != ""); err != nil {
		return err
	}
	if updateGOOS == "windows" && kind == "" && !strings.EqualFold(filepath.Base(exe), "silo-agent.exe") {
		return fmt.Errorf("%s: expected silo-agent.exe (with silo-agentw.exe next to it), as in the release zip", exe)
	}

	if err := confirmUpdate(e, *yes, updatePrompt(kind, exe, rel)); err != nil {
		return err
	}

	switch kind {
	case "Homebrew":
		err = brewUpgrade(e, exe, rel)
	case "winget":
		err = wingetUpgrade(e, exe, rel, *want != "", *yes)
	default:
		err = selfReplace(ctx, e, client, rel, exe)
	}
	if err != nil {
		return err
	}

	if *noRestart {
		e.printf("Restart the agent to use it: silo-agent restart\n")
	} else if err := restartAfterUpdate(ctx, e, exe); err != nil {
		fmt.Fprintf(e.stderr, "warning: %v\n", err)
		e.printf("Restart the agent yourself to use the new version\n")
	}
	// The restart released the old images (Windows); delete them now if we
	// can, otherwise at the next start or update.
	removeOldBinaries(oldBinaryDirs(exe)...)
	return nil
}

// packageManagerCanInstall refuses what Homebrew / winget cannot do.
func packageManagerCanInstall(kind string, rel update.Release, cur update.Version, curOK, pinned bool) error {
	if kind == "" {
		return nil
	}
	if rel.Version.Prerelease() {
		return fmt.Errorf("%s gets stable releases only, not the prerelease %s; install it from %s by hand", kind, rel.Version, releasePage(rel))
	}
	switch kind {
	case "Homebrew":
		if pinned {
			return fmt.Errorf("Homebrew installs the newest release only; drop --version, or install %s from %s by hand", rel.Version, releasePage(rel))
		}
	case "winget":
		if curOK && update.Compare(rel.Version, cur) < 0 {
			return fmt.Errorf("winget upgrade cannot downgrade; run `winget install --id %s --exact --version %s --force` yourself", wingetID, rel.Version)
		}
	}
	return nil
}

func releasePage(rel update.Release) string {
	if rel.URL != "" {
		return rel.URL
	}
	return "https://github.com/leros1337/silo/releases"
}

func updatePrompt(kind, exe string, rel update.Release) string {
	switch {
	case kind == "Homebrew":
		return fmt.Sprintf("Run `brew upgrade %s` to update silo-agent %s to %s?", brewFormula, version, rel.Version)
	case kind == "winget":
		return fmt.Sprintf("Run `winget upgrade --id %s` to update silo-agent %s to %s?", wingetID, version, rel.Version)
	case updateGOOS == "windows":
		return fmt.Sprintf("Replace silo-agent.exe and silo-agentw.exe in %s (%s) with %s?", filepath.Dir(exe), version, rel.Version)
	}
	return fmt.Sprintf("Replace %s (%s) with %s?", exe, version, rel.Version)
}

func confirmUpdate(e *env, yes bool, prompt string) error {
	if yes {
		return nil
	}
	if !e.isTTY {
		return usageError{"refusing to update without a terminal; pass --yes"}
	}
	fmt.Fprintf(e.stdout, "%s [y/N] ", prompt)
	line, _ := bufio.NewReader(e.stdin).ReadString('\n')
	if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
		return errors.New("update cancelled")
	}
	return nil
}

// selfReplace downloads and verifies the release and swaps the binaries:
// silo-agent in place (Linux, macOS), or silo-agent.exe and silo-agentw.exe
// with the running ones renamed to .old (Windows). On macOS the notification
// helper SiloAgent.app next to silo-agent is replaced too.
func selfReplace(ctx context.Context, e *env, client *update.Client, rel update.Release, exe string) error {
	e.printf("Downloading %s %s/%s and checking its signature...\n", rel.Tag, updateGOOS, runtime.GOARCH)
	p, err := client.FetchPayload(ctx, rel, updateGOOS, runtime.GOARCH)
	if err != nil {
		return err
	}
	check := func(tmp string) error { return checkNewBinary(tmp, rel.Version) }
	if updateGOOS == "windows" {
		err = update.ReplaceFiles(filepath.Dir(exe), p.Binaries, check)
	} else {
		err = update.ReplaceExecutable(exe, p.Binaries[0].Data, check)
	}
	if err != nil {
		return err
	}
	// After the binary, which has passed its check: an old helper works with
	// the new binary and the other way round, so a failure here costs only
	// the newer helper.
	if err := update.InstallApp(filepath.Dir(exe), p.App); err != nil {
		return fmt.Errorf("updated %s to %s, but not %s next to it (desktop notifications): %w", exe, rel.Version, update.AppBundle, err)
	}
	e.printf("Updated %s to %s\n", exe, rel.Version)
	return nil
}

// packageManagerTimeout bounds brew / winget; brew may update its taps first.
const packageManagerTimeout = 30 * time.Minute

// execPackageManager runs brew or winget on this terminal.
func execPackageManager(ctx context.Context, e *env, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = e.stdin, e.stdout, e.stderr
	return cmd.Run()
}

// findBrew looks for brew on PATH, then in the Homebrew prefix exe lives in,
// then in the default prefixes.
func findBrew(exe string) (string, error) {
	if p, err := lookPath("brew"); err == nil {
		return p, nil
	}
	var cands []string
	paths := []string{exe}
	if real, err := filepath.EvalSymlinks(exe); err == nil {
		paths = append(paths, real)
	}
	for _, p := range paths {
		if i := strings.Index(filepath.ToSlash(p), "/Cellar/"); i > 0 {
			cands = append(cands, filepath.Join(filepath.FromSlash(filepath.ToSlash(p)[:i]), "bin", "brew"))
		}
	}
	cands = append(cands, "/opt/homebrew/bin/brew", "/usr/local/bin/brew", "/home/linuxbrew/.linuxbrew/bin/brew")
	for _, c := range cands {
		if st, err := os.Stat(c); err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o111 != 0 {
			return c, nil
		}
	}
	return "", fmt.Errorf("cannot find brew on PATH, in /opt/homebrew/bin or in /usr/local/bin; run `brew upgrade %s` yourself", brewFormula)
}

func brewUpgrade(e *env, exe string, rel update.Release) error {
	brew, err := findBrew(exe)
	if err != nil {
		return err
	}
	e.printf("Running %s upgrade %s\n", brew, brewFormula)
	ctx, cancel := context.WithTimeout(context.Background(), packageManagerTimeout)
	defer cancel()
	if err := runPackageManager(ctx, e, brew, "upgrade", brewFormula); err != nil {
		return fmt.Errorf("brew upgrade %s: %w", brewFormula, err)
	}
	if err := checkNewBinary(exe, rel.Version); err != nil {
		fmt.Fprintf(e.stderr, "warning: after brew upgrade, %s: %v\n"+
			"         the tap may not have %s yet: try `brew update` and `silo-agent update` again later\n", exe, err, rel.Version)
		return nil
	}
	e.printf("Updated silo-agent to %s through Homebrew\n", rel.Version)
	return nil
}

// findWinget looks for winget on PATH, then for the App Installer alias.
func findWinget() (string, error) {
	if p, err := lookPath("winget"); err == nil {
		return p, nil
	}
	if local := os.Getenv("LOCALAPPDATA"); local != "" {
		p := filepath.Join(local, "Microsoft", "WindowsApps", "winget.exe")
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
	}
	return "", fmt.Errorf("cannot find winget (App Installer); run `winget upgrade --id %s` yourself", wingetID)
}

// wingetUpgrade runs `winget upgrade` for the portable package. winget
// deletes the old files first and fails on a running .exe (this process, and
// silo-agentw.exe while the agent runs), but Windows lets a running .exe be
// renamed: both are moved out of the package folder first and put back if
// winget fails or installs nothing.
func wingetUpgrade(e *env, exe string, rel update.Release, pinned, yes bool) error {
	winget, err := findWinget()
	if err != nil {
		return err
	}
	dir := filepath.Dir(exe)
	moved, err := update.MoveAside(dir, update.BinaryNames("windows"), updateOldDir())
	if err != nil {
		return err
	}
	args := []string{"upgrade", "--id", wingetID, "--exact"}
	if pinned {
		args = append(args, "--version", rel.Version.String())
	}
	if yes {
		args = append(args, "--accept-source-agreements", "--accept-package-agreements", "--disable-interactivity")
	}
	e.printf("Running winget %s\n", strings.Join(args, " "))
	ctx, cancel := context.WithTimeout(context.Background(), packageManagerTimeout)
	defer cancel()
	runErr := runPackageManager(ctx, e, winget, args...)
	restored, restoreErr := update.RestoreMoved(moved)
	switch {
	case runErr != nil && restoreErr != nil:
		return fmt.Errorf("winget upgrade: %w; putting the old files back: %v", runErr, restoreErr)
	case runErr != nil:
		return fmt.Errorf("winget upgrade: %w (nothing changed)", runErr)
	case restoreErr != nil:
		return restoreErr
	case len(restored) > 0:
		return fmt.Errorf("winget reported success but did not install %s; the old files are back in place", strings.Join(restored, ", "))
	}
	if err := checkNewBinary(exe, rel.Version); err != nil {
		fmt.Fprintf(e.stderr, "warning: after winget upgrade, %s: %v\n"+
			"         winget may not have %s yet; try again later\n", exe, err, rel.Version)
		return nil
	}
	e.printf("Updated silo-agent to %s through winget\n", rel.Version)
	return nil
}

// defaultOldDir is where a winget update parks the running binaries: under
// %LOCALAPPDATA%, the same volume as the winget package folder.
func defaultOldDir() string {
	local := os.Getenv("LOCALAPPDATA")
	if local == "" {
		var err error
		if local, err = os.UserCacheDir(); err != nil {
			return ""
		}
	}
	return filepath.Join(local, "silo", "old")
}

// oldBinaryDirs lists where a Windows update leaves *.old binaries; nothing
// elsewhere.
func oldBinaryDirs(exe string) []string {
	if updateGOOS != "windows" || exe == "" {
		return nil
	}
	dirs := []string{filepath.Dir(exe)}
	if d := updateOldDir(); d != "" {
		dirs = append(dirs, d)
	}
	return dirs
}

// removeOldBinaries deletes binaries an update moved aside, best-effort: an
// image that still runs cannot be deleted on Windows.
func removeOldBinaries(dirs ...string) { update.RemoveOld(dirs...) }

// cleanupOldBinariesInBackground runs at daemon start on Windows: now, and
// once more after the `update` that started this daemon has exited.
func cleanupOldBinariesInBackground() {
	exe, _ := updateExecutable()
	dirs := oldBinaryDirs(exe)
	if len(dirs) == 0 {
		return
	}
	go func() {
		removeOldBinaries(dirs...)
		time.Sleep(time.Minute)
		removeOldBinaries(dirs...)
	}()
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

// loginServiceManager is `silo-agent service`'s manager for this config.
func loginServiceManager(e *env, exe string) (service.Manager, error) {
	cfg, err := config.Load(e.dir)
	if err != nil {
		return nil, err
	}
	return serviceManager(serviceSpec(e, exe, cfg, false))
}

// restartLoginService restarts the agent that `service install` set up
// (launchd, the Windows Run entry, systemd); otherwise it says how to pick
// up the new binary.
func restartLoginService(ctx context.Context, e *env, exe string) error {
	if updateGOOS != "windows" && os.Geteuid() == 0 && os.Getenv("SUDO_USER") != "" {
		e.printf("Ran as root via sudo: as %s, run `silo-agent restart`\n", os.Getenv("SUDO_USER"))
		return nil
	}
	mgr, err := updateServiceManager(e, exe)
	if err != nil {
		return err
	}
	if !mgr.Installed() {
		e.printf("The agent is not set up to start at login: restart any running `silo-agent start` to use the new version\n")
		return nil
	}
	return mgr.Restart(ctx, e.stdout)
}
