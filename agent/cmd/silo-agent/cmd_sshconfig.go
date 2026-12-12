package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/leros1337/silo/agent/internal/config"
	"github.com/leros1337/silo/agent/internal/sshconfig"
)

const sshConfigUsage = "usage: silo-agent ssh-config install [--host PATTERN]... [--when-away [--idle 60s]] | uninstall | status  [--file PATH]"

// agentGOOS picks the IdentityAgent syntax (Windows pipe vs unix socket).
func agentGOOS() string { return runtime.GOOS }

type hostList []string

func (h *hostList) String() string { return strings.Join(*h, " ") }
func (h *hostList) Set(v string) error {
	if err := sshconfig.ValidateHost(v); err != nil {
		return err
	}
	*h = append(*h, v)
	return nil
}

func defaultSSHConfig() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".ssh", "config"), nil
}

func cmdSSHConfig(e *env, args []string) error {
	if len(args) == 0 {
		return usageError{sshConfigUsage}
	}
	sub := args[0]
	fs := newFlags(e, "ssh-config "+sub)
	var hosts hostList
	fs.Var(&hosts, "host", "only for this Host pattern (repeatable; default: every host)")
	file := fs.String("file", "", "ssh config file (default ~/.ssh/config)")
	whenAway := fs.Bool("when-away", false, "use silo-agent only while you are away (`silo-agent away`); your other agent otherwise")
	idle := fs.Duration("idle", 0, "with --when-away: no input this long counts as away (saved as away_idle; default 60s)")
	if err := parse(fs, args[1:]); err != nil {
		return err
	}
	switch sub {
	case "install", "uninstall", "status":
	default:
		return usageError{sshConfigUsage}
	}
	if (len(hosts) > 0 || *whenAway) && sub != "install" {
		return usageError{"--host and --when-away only apply to `ssh-config install`"}
	}
	if *idle != 0 && !*whenAway {
		return usageError{"--idle needs --when-away"}
	}
	if *idle < 0 {
		return usageError{"--idle must be positive"}
	}
	path := *file
	if path == "" {
		p, err := defaultSSHConfig()
		if err != nil {
			return err
		}
		path = p
	}
	cfg, err := config.Load(e.dir)
	if err != nil {
		return err
	}
	agent := sshconfig.AgentValue(agentGOOS(), cfg.AgentAddress())

	switch sub {
	case "install":
		if len(hosts) == 0 {
			hosts = hostList{"*"}
		}
		b := sshconfig.Block{Hosts: hosts, Agent: agent}
		if *whenAway {
			return e.installWhenAway(path, b, cfg, *idle)
		}
		changed, err := sshconfig.InstallFile(path, b)
		if err != nil {
			return err
		}
		if !changed {
			e.printf("%s already points %s at silo-agent\n", path, hosts.String())
			return nil
		}
		e.printf("Added to %s (previous version: %s%s):\n\n  Host %s\n      IdentityAgent %s\n\n",
			path, path, sshconfig.BackupSuffix, hosts.String(), agent)
		e.printf("ssh, scp, sftp and git over SSH now use silo-agent for these hosts, whatever SSH_AUTH_SOCK says.\n")
		reportConflicts(e, path)
		warnAgentMissing(e, cfg)
		e.printf("\nCommit signing (git commit -S, ssh-keygen -Y sign) does not read ssh config: it needs\n"+
			"SSH_AUTH_SOCK=%s (see `silo-agent keys`).\n", cfg.AgentAddress())
		if runtime.GOOS == "windows" {
			e.printf("Git for Windows uses its own ssh unless core.sshCommand points at C:/Windows/System32/OpenSSH/ssh.exe.\n")
		}
		return nil

	case "uninstall":
		removed, err := sshconfig.UninstallFile(path)
		if err != nil {
			return err
		}
		if removed {
			e.printf("Removed the silo-agent block from %s (previous version: %s%s)\n", path, path, sshconfig.BackupSuffix)
		} else {
			e.printf("%s has no silo-agent block\n", path)
		}
		return nil

	default:
		content, err := os.ReadFile(path)
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		b, ok, err := sshconfig.Find(content)
		if err != nil {
			return err
		}
		if !ok {
			e.printf("ssh config: not installed (%s)\n", path)
			return nil
		}
		if b.Exec != "" {
			e.printf("ssh config: installed, only while you are away (%s)\n  Hosts %s\n      IdentityAgent %s  when `%s` exits 0\n",
				path, strings.Join(b.Hosts, " "), b.Agent, b.Exec)
			st := awayCheck(cfg.AgentAddress(), cfg.AwayThreshold())
			e.printf("  now: %s (threshold %s)\n", st, cfg.AwayThreshold())
		} else {
			e.printf("ssh config: installed (%s)\n  Host %s\n      IdentityAgent %s\n", path, strings.Join(b.Hosts, " "), b.Agent)
		}
		if b.Agent != agent {
			e.printf("warning: the agent is now at %s; re-run `silo-agent ssh-config install`\n", agent)
		}
		if b.Exec != "" {
			return nil
		}
		reportConflicts(e, path)
		warnAgentMissing(e, cfg)
		return nil
	}
}

// reportConflicts lists other IdentityAgent lines; the silo block comes first,
// so they no longer apply to the hosts it matches.
func reportConflicts(e *env, path string) {
	content, err := os.ReadFile(path)
	if err != nil {
		return
	}
	cs := sshconfig.Conflicts(content)
	if len(cs) == 0 {
		return
	}
	e.printf("\nOther IdentityAgent lines, now overridden for the hosts the silo block matches\n(narrow it with --host to keep them):\n")
	for _, c := range cs {
		where := "global"
		if c.Host != "" {
			where = "Host " + c.Host
		}
		e.printf("  line %d (%s): IdentityAgent %s\n", c.Line, where, c.Value)
	}
}

func warnAgentMissing(e *env, cfg config.Config) {
	if runtime.GOOS == "windows" {
		return
	}
	if _, err := os.Stat(cfg.SocketPath); err != nil {
		e.printf("\nnote: %s does not exist yet; start the agent (`silo-agent service install` or `silo-agent start`)\n", cfg.SocketPath)
	}
}

// installWhenAway writes the conditional block: ssh asks `silo-agent away`
// for each connection to the matched hosts and uses silo-agent only while it
// exits 0; the user's own IdentityAgent / SSH_AUTH_SOCK applies otherwise.
func (e *env) installWhenAway(path string, b sshconfig.Block, cfg config.Config, idle time.Duration) error {
	exe, home, err := e.selfCommand()
	if err != nil {
		return err
	}
	if b.Exec, err = awayCommand(agentGOOS(), exe, home); err != nil {
		return err
	}
	if idle > 0 && idle != cfg.AwayThreshold() {
		cfg.AwayIdle = config.Duration(idle)
		if err := config.Save(e.dir, cfg); err != nil {
			return err
		}
	}
	changed, err := sshconfig.InstallFile(path, b)
	if err != nil {
		return err
	}
	if changed {
		e.printf("Added to %s (previous version: %s%s):\n\n", path, path, sshconfig.BackupSuffix)
	} else {
		e.printf("%s already has this block:\n\n", path)
	}
	content, _ := os.ReadFile(path)
	if lines := strings.SplitAfter(string(content), "\n"); len(lines) > 3 {
		for _, l := range lines[1:3] {
			e.printf("  %s", l)
		}
	}
	e.printf("\nWhile you are away (no keyboard or mouse input for %s), ssh and git over SSH\n"+
		"to %s ask your phone; otherwise your usual agent (1Password, ...) answers.\n", cfg.AwayThreshold(), strings.Join(b.Hosts, " "))
	e.printf("Check it any time with `silo-agent away -v`.\n")
	if runtime.GOOS == "windows" {
		e.printf("Git for Windows uses its own ssh unless core.sshCommand points at C:/Windows/System32/OpenSSH/ssh.exe.\n")
	}
	warnAgentMissing(e, cfg)
	e.printf("\n")
	return e.printSignSetup(cfg)
}
