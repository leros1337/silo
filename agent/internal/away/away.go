// Package away decides whether the user is away from this computer: no
// keyboard or mouse input for a while. `silo-agent away` (run by ssh's
// `Match exec`) and the commit signer use it to send requests to the phone
// instead of an agent that needs someone at the keyboard (1Password,
// Secretive, …).
package away

import (
	"errors"
	"fmt"
	"time"

	"github.com/leros1337/silo/agent/internal/listener"
)

// Replaced in tests.
var (
	idleFunc = Idle
	dialFunc = func(addr string) error {
		c, err := listener.Dial(addr, 500*time.Millisecond)
		if err == nil {
			_ = c.Close()
		}
		return err
	}
)

// ErrLocked is what Idle returns when it cannot tell the idle time but the
// screen is locked or the screen saver runs (some Linux desktops): away.
var ErrLocked = errors.New("screen locked")

// Idle returns the time since the last keyboard or mouse input in this
// desktop session, or ErrLocked.
func Idle() (time.Duration, error) { return idle() }

// Status is one decision and why.
type Status struct {
	Idle    time.Duration
	IdleErr error // the idle time could not be read: not away, unless ErrLocked
	AgentUp bool  // the silo agent answered at its socket / pipe
	Away    bool
}

// Check reports away when the silo agent at addr answers and there has been no
// input for at least threshold (or the screen is locked). When either is
// unknown it reports not away, so requests keep going to the agent at the
// keyboard.
func Check(addr string, threshold time.Duration) Status {
	var s Status
	s.AgentUp = dialFunc(addr) == nil
	s.Idle, s.IdleErr = idleFunc()
	locked := errors.Is(s.IdleErr, ErrLocked)
	s.Away = s.AgentUp && (locked || s.IdleErr == nil && s.Idle >= threshold)
	return s
}

// String explains the decision in one line.
func (s Status) String() string {
	switch {
	case !s.AgentUp:
		return "not away: silo-agent is not running"
	case errors.Is(s.IdleErr, ErrLocked):
		return "away: the screen is locked"
	case s.IdleErr != nil:
		return fmt.Sprintf("not away: cannot read the idle time (%v)", s.IdleErr)
	case s.Away:
		return fmt.Sprintf("away: no keyboard or mouse input for %s", s.Idle.Round(time.Second))
	default:
		return fmt.Sprintf("not away: last input %s ago", s.Idle.Round(time.Second))
	}
}
