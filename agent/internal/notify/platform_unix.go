//go:build !darwin && !windows

package notify

import (
	"fmt"
	"os/exec"
)

// Platform returns the poster for this desktop: notify-send (libnotify).
func Platform() (Poster, error) {
	bin, err := exec.LookPath("notify-send")
	if err != nil {
		return nil, fmt.Errorf("%w: notify-send not found (install libnotify-bin or libnotify)", ErrUnavailable)
	}
	return newNotifySend(bin, runCommand), nil
}

// Unregister undoes what Platform sets up; nothing here.
func Unregister() error { return nil }
