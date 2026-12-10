package notify

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/leros1337/silo/agent/internal/procattr"
)

// ErrUnavailable: this desktop can't show notifications (helper missing, no
// notification tool installed).
var ErrUnavailable = errors.New("notify: desktop notifications are not available")

// postTimeout bounds each notification command.
const postTimeout = 20 * time.Second

// runFunc runs a command and returns its stdout; env adds variables.
type runFunc func(ctx context.Context, name string, args, env []string) ([]byte, error)

// runCommand runs name without a console window (Windows) and folds stderr
// into the error.
func runCommand(ctx context.Context, name string, args, env []string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, postTimeout)
	defer cancel()
	cmd := procattr.HideConsole(exec.CommandContext(ctx, name, args...))
	if len(env) > 0 {
		cmd.Env = append(cmd.Environ(), env...)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return out, fmt.Errorf("%s: %w: %s", name, err, msg)
		}
		return out, fmt.Errorf("%s: %w", name, err)
	}
	return out, nil
}

// helperPoster runs SiloAgent.app's silo-notify (macOS).
type helperPoster struct {
	helper string
	run    runFunc
}

func (p helperPoster) Post(m Message) error {
	_, err := p.run(context.Background(), p.helper, []string{"post", "--id", m.ID, "--title", m.Title, "--body", m.Body}, nil)
	return err
}
