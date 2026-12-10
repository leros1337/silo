package notify

import (
	"fmt"
	"os"
)

// Platform returns the poster for this desktop: SiloAgent.app's helper,
// shipped next to silo-agent.
func Platform() (Poster, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	helper, ok := findHelper(exe)
	if !ok {
		return nil, fmt.Errorf("%w: %s is not next to %s", ErrUnavailable, AppName, exe)
	}
	return helperPoster{helper: helper, run: runCommand}, nil
}

// Unregister undoes what Platform sets up; nothing here.
func Unregister() error { return nil }
