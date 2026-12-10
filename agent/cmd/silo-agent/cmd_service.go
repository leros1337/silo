package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/leros1337/silo/agent/internal/config"
	"github.com/leros1337/silo/agent/internal/notify"
	"github.com/leros1337/silo/agent/internal/service"
)

const serviceUsage = "usage: silo-agent service install [--set-env] | uninstall | status | restart"

func cmdService(e *env, args []string) error {
	if len(args) == 0 {
		return usageError{serviceUsage}
	}
	sub := args[0]
	fs := newFlags(e, "service "+sub)
	setEnv := fs.Bool("set-env", false, "also point GUI apps at the agent (macOS launchd env / Windows user env)")
	if err := parse(fs, args[1:]); err != nil {
		return err
	}
	switch sub {
	case "install", "uninstall", "status", "restart":
	default:
		return usageError{serviceUsage}
	}
	if *setEnv && sub != "install" {
		return usageError{"--set-env only applies to `service install`"}
	}
	cfg, err := config.Load(e.dir)
	if err != nil {
		return err
	}
	exe, exeErr := service.ResolveExecutable()
	if sub == "install" || (sub == "restart" && runtime.GOOS == "windows") {
		if exeErr != nil {
			return exeErr
		}
		if sub == "install" {
			// An agent without an identity would crash-loop at login.
			if _, _, _, err := e.loadIdentity(cfg, false, e.cliLogger()); err != nil {
				return err
			}
		}
	}
	mgr, err := serviceManager(serviceSpec(e, exe, cfg, *setEnv))
	if err != nil {
		return err
	}
	// Windows restarts whatever serves the pipe; launchd and systemd can
	// only restart what they started.
	if sub == "restart" && runtime.GOOS != "windows" && !mgr.Installed() {
		return errNotInstalled
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	switch sub {
	case "install":
		return mgr.Install(ctx, e.stdout)
	case "uninstall":
		if err := mgr.Uninstall(ctx, e.stdout); err != nil {
			return err
		}
		// Windows: the toast registration under HKCU.
		if err := notify.Unregister(); err != nil {
			fmt.Fprintf(e.stderr, "warning: notifications: %v\n", err)
		}
		return nil
	case "restart":
		return mgr.Restart(ctx, e.stdout)
	default:
		return mgr.Status(ctx, e.stdout)
	}
}

// serviceSpec is what the login service runs for this config directory.
func serviceSpec(e *env, exe string, cfg config.Config, setEnv bool) service.Spec {
	spec := service.Spec{Exe: exe, SetEnv: setEnv, Socket: cfg.SocketPath, Pipe: cfg.PipeName}
	if def, err := config.DefaultDir(); err != nil || filepath.Clean(def) != filepath.Clean(e.dir) {
		spec.Home = e.dir
	}
	return spec
}

var errNotInstalled = errors.New("the agent is not set up to start at login, so there is nothing to restart: " +
	"stop the running `silo-agent start` (Ctrl-C) and start it again, or run `silo-agent service install`")

// cmdRestart is `service restart`, for after an update or a config change.
func cmdRestart(e *env, args []string) error {
	if len(args) > 0 && args[0] != "-h" && args[0] != "--help" {
		return usageError{"usage: silo-agent restart"}
	}
	return cmdService(e, append([]string{"restart"}, args...))
}

func serviceManager(spec service.Spec) (service.Manager, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	switch runtime.GOOS {
	case "darwin":
		spec.LogFile = filepath.Join(home, "Library", "Logs", "silo", "agent.log")
		return &service.Launchd{Spec: spec, UserHome: home, UID: os.Getuid(), Runner: service.ExecRunner{}}, nil
	case "windows":
		local := os.Getenv("LOCALAPPDATA")
		if local == "" {
			if local, err = os.UserCacheDir(); err != nil {
				return nil, err
			}
		}
		spec.LogFile = filepath.Join(local, "silo", "agent.log")
		return &service.Windows{Spec: spec, Hooks: service.NewWinHooks(spec.Pipe)}, nil
	default:
		cfgHome := os.Getenv("XDG_CONFIG_HOME")
		if cfgHome == "" {
			cfgHome = filepath.Join(home, ".config")
		}
		return &service.Systemd{Spec: spec, ConfigHome: cfgHome, Runner: service.ExecRunner{}}, nil
	}
}
