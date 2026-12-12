//go:build linux

package away

import (
	"errors"
	"fmt"
	"time"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"
)

// Linux has no single idle API. In order:
//  1. GNOME (X11 and Wayland): Mutter's IdleMonitor, idle time in ms.
//  2. Any desktop with a freedesktop screen saver (KDE, Xfce, Cinnamon, MATE):
//     a running screen saver or lock counts as away.
//  3. systemd-logind: the session's LockedHint, or IdleHint with its start
//     time (set by GNOME, KDE and others).
func idle() (time.Duration, error) {
	var errs []error
	if sess, err := dbus.ConnectSessionBus(); err == nil {
		defer sess.Close()
		if d, err := mutterIdle(sess); err == nil {
			return d, nil
		} else {
			errs = append(errs, err)
		}
		if active, err := screenSaverActive(sess); err == nil && active {
			return 0, ErrLocked
		} else if err != nil {
			errs = append(errs, err)
		}
	} else {
		errs = append(errs, fmt.Errorf("session bus: %w", err))
	}
	if d, err := logindIdle(); err == nil {
		return d, nil
	} else {
		errs = append(errs, err)
	}
	return 0, errors.Join(errs...)
}

const callTimeout = 300 * time.Millisecond

func call(c *dbus.Conn, dest, path, method string, out any) error {
	obj := c.Object(dest, dbus.ObjectPath(path))
	ch := make(chan *dbus.Call, 1)
	obj.Go(method, 0, ch)
	select {
	case r := <-ch:
		if r.Err != nil {
			return r.Err
		}
		return r.Store(out)
	case <-time.After(callTimeout):
		return fmt.Errorf("%s: no answer", method)
	}
}

func mutterIdle(c *dbus.Conn) (time.Duration, error) {
	var ms uint64
	err := call(c, "org.gnome.Mutter.IdleMonitor", "/org/gnome/Mutter/IdleMonitor/Core",
		"org.gnome.Mutter.IdleMonitor.GetIdletime", &ms)
	return time.Duration(ms) * time.Millisecond, err
}

func screenSaverActive(c *dbus.Conn) (bool, error) {
	var on bool
	err := call(c, "org.freedesktop.ScreenSaver", "/org/freedesktop/ScreenSaver",
		"org.freedesktop.ScreenSaver.GetActive", &on)
	return on, err
}

func logindIdle() (time.Duration, error) {
	sys, err := dbus.ConnectSystemBus()
	if err != nil {
		return 0, fmt.Errorf("system bus: %w", err)
	}
	defer sys.Close()
	obj := sys.Object("org.freedesktop.login1", "/org/freedesktop/login1/session/auto")
	prop := func(name string) (dbus.Variant, error) {
		return obj.GetProperty("org.freedesktop.login1.Session." + name)
	}
	if v, err := prop("LockedHint"); err == nil {
		if locked, _ := v.Value().(bool); locked {
			return 0, ErrLocked
		}
	} else {
		return 0, fmt.Errorf("logind: %w", err)
	}
	v, err := prop("IdleHint")
	if err != nil {
		return 0, fmt.Errorf("logind: %w", err)
	}
	if idle, _ := v.Value().(bool); !idle {
		return 0, nil
	}
	v, err = prop("IdleSinceHintMonotonic")
	if err != nil {
		return 0, fmt.Errorf("logind: %w", err)
	}
	since, _ := v.Value().(uint64)
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0, err
	}
	now := uint64(ts.Nano() / 1000)
	if since == 0 || since > now {
		return 0, errors.New("logind: no idle start time")
	}
	return time.Duration(now-since) * time.Microsecond, nil
}
