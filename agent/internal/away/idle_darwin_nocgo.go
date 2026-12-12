//go:build darwin && !cgo

package away

import (
	"errors"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// Without cgo (cross-compiled builds) read the same IOHIDSystem value
// through ioreg.
func idle() (time.Duration, error) {
	out, err := exec.Command("/usr/sbin/ioreg", "-c", "IOHIDSystem", "-d", "4").Output()
	if err != nil {
		return 0, err
	}
	return parseIoreg(string(out))
}

func parseIoreg(out string) (time.Duration, error) {
	for _, l := range strings.Split(out, "\n") {
		if !strings.Contains(l, `"HIDIdleTime"`) {
			continue
		}
		f := strings.Fields(l)
		ns, err := strconv.ParseInt(f[len(f)-1], 10, 64)
		if err != nil {
			return 0, err
		}
		return time.Duration(ns), nil
	}
	return 0, errors.New("ioreg: no HIDIdleTime")
}
