package service

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Systemd manages ~/.config/systemd/user/silo-agent.service.
type Systemd struct {
	Spec       Spec
	ConfigHome string // $XDG_CONFIG_HOME or ~/.config
	Runner     Runner
}

func (s *Systemd) UnitPath() string {
	return filepath.Join(s.ConfigHome, "systemd", "user", UnitName)
}

func (s *Systemd) systemctl(ctx context.Context, args ...string) ([]byte, error) {
	return s.Runner.Run(ctx, "systemctl", append([]string{"--user"}, args...)...)
}

func (s *Systemd) Install(ctx context.Context, out io.Writer) error {
	if err := CheckExecutable(s.Spec.Exe); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.UnitPath()), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(s.UnitPath(), SystemdUnit(s.Spec), 0o644); err != nil {
		return err
	}
	if b, err := s.systemctl(ctx, "daemon-reload"); err != nil {
		return cmdError("systemctl --user daemon-reload", b, err)
	}
	if b, err := s.systemctl(ctx, "enable", "--now", UnitName); err != nil {
		return cmdError("systemctl --user enable --now", b, err)
	}
	fmt.Fprintf(out, "Installed and started %s\n  unit: %s\n  logs: journalctl --user -u %s\n", UnitName, s.UnitPath(), UnitName)
	if s.Spec.SetEnv {
		fmt.Fprintf(out, "  --set-env is not automated on Linux; add `export SSH_AUTH_SOCK=%s` to your shell profile\n", s.Spec.Socket)
	}
	return nil
}

func (s *Systemd) Uninstall(ctx context.Context, out io.Writer) error {
	_, _ = s.systemctl(ctx, "disable", "--now", UnitName)
	if err := os.Remove(s.UnitPath()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	_, _ = s.systemctl(ctx, "daemon-reload")
	fmt.Fprintf(out, "Uninstalled %s\n", UnitName)
	return nil
}

func (s *Systemd) Restart(ctx context.Context, out io.Writer) error {
	if b, err := s.systemctl(ctx, "restart", UnitName); err != nil {
		return cmdError("systemctl --user restart", b, err)
	}
	fmt.Fprintf(out, "Restarted %s\n", UnitName)
	return nil
}

func (s *Systemd) Status(ctx context.Context, out io.Writer) error {
	// is-enabled / is-active exit non-zero for "disabled" / "inactive"; the
	// output is what matters.
	en, _ := s.systemctl(ctx, "is-enabled", UnitName)
	ac, _ := s.systemctl(ctx, "is-active", UnitName)
	word := func(b []byte) string {
		if w := strings.TrimSpace(string(b)); w != "" {
			return w
		}
		return "unknown"
	}
	fmt.Fprintf(out, "systemd unit: %s\n  enabled: %s\n  active:  %s\n", s.UnitPath(), word(en), word(ac))
	return nil
}
