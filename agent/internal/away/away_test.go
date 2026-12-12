package away

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func fake(t *testing.T, idle time.Duration, idleErr, dialErr error) {
	t.Helper()
	oi, od := idleFunc, dialFunc
	t.Cleanup(func() { idleFunc, dialFunc = oi, od })
	idleFunc = func() (time.Duration, error) { return idle, idleErr }
	dialFunc = func(string) error { return dialErr }
}

func TestCheck(t *testing.T) {
	down := errors.New("connection refused")
	noIdle := errors.New("no session bus")
	for _, tc := range []struct {
		name    string
		idle    time.Duration
		idleErr error
		dialErr error
		want    bool
		says    string
	}{
		{"idle long enough", 90 * time.Second, nil, nil, true, "away: no keyboard or mouse input for 1m30s"},
		{"exactly the threshold", 60 * time.Second, nil, nil, true, "away"},
		{"recent input", 5 * time.Second, nil, nil, false, "not away: last input 5s ago"},
		{"agent not running", time.Hour, nil, down, false, "not away: silo-agent is not running"},
		{"idle unknown", 0, noIdle, nil, false, "cannot read the idle time (no session bus)"},
		{"screen locked", 0, ErrLocked, nil, true, "away: the screen is locked"},
		{"screen locked, agent down", 0, ErrLocked, down, false, "not running"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake(t, tc.idle, tc.idleErr, tc.dialErr)
			s := Check("/x.sock", 60*time.Second)
			if s.Away != tc.want {
				t.Fatalf("Away = %v, want %v (%s)", s.Away, tc.want, s)
			}
			if !strings.Contains(s.String(), tc.says) {
				t.Fatalf("String() = %q, want it to contain %q", s, tc.says)
			}
		})
	}
}

// The real idle source must answer on a desktop; on CI it may not.
func TestIdleRuns(t *testing.T) {
	d, err := Idle()
	if errors.Is(err, ErrLocked) {
		return
	}
	if err != nil {
		t.Skipf("no idle source here: %v", err)
	}
	if d < 0 || d > 400*24*time.Hour {
		t.Fatalf("implausible idle time %s", d)
	}
}
