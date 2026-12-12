//go:build windows

package away

import (
	"errors"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user32           = windows.NewLazySystemDLL("user32.dll")
	kernel32         = windows.NewLazySystemDLL("kernel32.dll")
	getLastInputInfo = user32.NewProc("GetLastInputInfo")
	getTickCount     = kernel32.NewProc("GetTickCount")
)

type lastInputInfo struct {
	cbSize uint32
	dwTime uint32
}

// idle uses GetLastInputInfo: the tick count of the last input in this
// session. Both counters are 32-bit milliseconds, so the difference is taken
// modulo 2^32 (they wrap after 49.7 days).
func idle() (time.Duration, error) {
	li := lastInputInfo{cbSize: uint32(unsafe.Sizeof(lastInputInfo{}))}
	if r, _, err := getLastInputInfo.Call(uintptr(unsafe.Pointer(&li))); r == 0 {
		if err == nil || errors.Is(err, windows.ERROR_SUCCESS) {
			err = errors.New("GetLastInputInfo failed")
		}
		return 0, err
	}
	now, _, _ := getTickCount.Call()
	return time.Duration(uint32(now)-li.dwTime) * time.Millisecond, nil
}
