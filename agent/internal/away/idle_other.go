//go:build !darwin && !linux && !windows

package away

import (
	"errors"
	"time"
)

func idle() (time.Duration, error) { return 0, errors.New("idle time is not supported on this OS") }
