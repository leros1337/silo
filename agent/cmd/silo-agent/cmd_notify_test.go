package main

import (
	"errors"
	"strings"
	"testing"

	"github.com/leros1337/silo/agent/internal/config"
	"github.com/leros1337/silo/agent/internal/notify"
	"github.com/leros1337/silo/agent/internal/update"
)

type fakePoster struct {
	msgs []notify.Message
	err  error
}

func (f *fakePoster) Post(m notify.Message) error {
	f.msgs = append(f.msgs, m)
	return f.err
}

func stubPoster(t *testing.T, p notify.Poster, err error) {
	t.Helper()
	oldPause := notifyTestPause
	notifyTestPause = 0
	t.Cleanup(func() { notifyTestPause = oldPause })
	old := notifyPlatform
	notifyPlatform = func() (notify.Poster, error) { return p, err }
	t.Cleanup(func() { notifyPlatform = old })
}

func TestNotifyOnOffStatus(t *testing.T) {
	home := t.TempDir()
	run(t, home, "init", "--identity-store", "file", "--relay", "off", "--listen", "127.0.0.1")
	stubPoster(t, &fakePoster{}, nil)
	restarts := stubRestart(t)

	if code, out, _ := run(t, home, "notify"); code != 0 || !strings.Contains(out, "Desktop notifications: on") {
		t.Fatalf("status %d %q", code, out)
	}
	if code, out, errs := run(t, home, "notify", "off"); code != 0 || !strings.Contains(out, "off") {
		t.Fatalf("off %d %q %q", code, out, errs)
	}
	if cfg, _ := config.Load(home); cfg.NotificationsOn() || *restarts != 1 {
		t.Fatalf("off not saved (restarts %d)", *restarts)
	}
	if _, out, _ := run(t, home, "notify", "status"); !strings.Contains(out, "Desktop notifications: off") {
		t.Fatalf("status after off %q", out)
	}
	// Already off: nothing to restart.
	run(t, home, "notify", "off")
	if *restarts != 1 {
		t.Fatalf("restarted for no change: %d", *restarts)
	}
	run(t, home, "notify", "on")
	if cfg, _ := config.Load(home); !cfg.NotificationsOn() || *restarts != 2 {
		t.Fatalf("on not saved (restarts %d)", *restarts)
	}
	if code, _, errs := run(t, home, "notify", "loud"); code != 2 || !strings.Contains(errs, "usage") {
		t.Fatalf("bad arg %d %q", code, errs)
	}
}

// notify test shows a sample request and its approval, like a real one.
func TestNotifyTest(t *testing.T) {
	home := t.TempDir()
	run(t, home, "init", "--identity-store", "file", "--relay", "off", "--listen", "127.0.0.1")
	p := &fakePoster{}
	stubPoster(t, p, nil)
	if code, out, errs := run(t, home, "notify", "test"); code != 0 || !strings.Contains(out, "Sent a test notification") {
		t.Fatalf("%d %q %q", code, out, errs)
	}
	if len(p.msgs) != 2 || p.msgs[0].ID != p.msgs[1].ID || !strings.HasPrefix(p.msgs[0].Title, "Approve on ") ||
		!strings.HasPrefix(p.msgs[1].Title, "Signed request from ") {
		t.Fatalf("%+v", p.msgs)
	}

	stubPoster(t, nil, notify.ErrUnavailable)
	if code, _, errs := run(t, home, "notify", "test"); code != 1 || !strings.Contains(errs, "not available") {
		t.Fatalf("unavailable %d %q", code, errs)
	}
	stubPoster(t, &fakePoster{err: errors.New("notifications are off for Silo Agent")}, nil)
	if code, _, errs := run(t, home, "notify", "test"); code != 1 || !strings.Contains(errs, "off for Silo Agent") {
		t.Fatalf("post error %d %q", code, errs)
	}
}

// silo-agent update installs the helper where notify looks for it.
func TestAppBundleNamesAgree(t *testing.T) {
	if update.AppBundle != notify.AppName {
		t.Fatalf("update.AppBundle %q != notify.AppName %q", update.AppBundle, notify.AppName)
	}
}
