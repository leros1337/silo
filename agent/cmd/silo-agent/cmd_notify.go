package main

import (
	"fmt"
	"runtime"
	"time"

	"github.com/leros1337/silo/agent/internal/broker"
	"github.com/leros1337/silo/agent/internal/config"
	"github.com/leros1337/silo/agent/internal/notify"
	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/sshwire"
)

// notifyPlatform builds this desktop's notification poster (replaced in tests).
var notifyPlatform = notify.Platform

const notifyUsage = "usage: silo-agent notify [status | on | off | test]"

// cmdNotify shows or changes desktop notifications for sign requests.
func cmdNotify(e *env, args []string) error {
	sub := "status"
	if len(args) > 0 {
		sub = args[0]
	}
	if len(args) > 1 {
		return usageError{notifyUsage}
	}
	cfg, err := config.Load(e.dir)
	if err != nil {
		return err
	}
	switch sub {
	case "status":
		state := "on"
		if !cfg.NotificationsOn() {
			state = "off (silo-agent notify on)"
		}
		e.printf("Desktop notifications: %s\n", state)
		if _, err := notifyPlatform(); err != nil {
			e.printf("  not available here: %v\n", err)
		}
		e.printf("  shown when a request is sent to the phone, then when it is approved, denied or expires\n")
		return nil
	case "on", "off":
		on := sub == "on"
		if cfg.NotificationsOn() == on {
			e.printf("Desktop notifications are already %s.\n", sub)
			return nil
		}
		cfg.SetNotifications(on)
		if err := config.Save(e.dir, cfg); err != nil {
			return err
		}
		e.printf("Desktop notifications %s.\n", sub)
		if on {
			if _, err := notifyPlatform(); err != nil {
				e.printf("  not available here: %v\n", err)
			}
		}
		restartAgent(e, cfg)
		return nil
	case "test":
		return notifyTest(e, cfg)
	}
	return usageError{notifyUsage}
}

// notifyTest shows a sample request and its approval. On macOS the first one
// makes the system ask whether Silo Agent may send notifications.
func notifyTest(e *env, cfg config.Config) error {
	p, err := notifyPlatform()
	if err != nil {
		return fmt.Errorf("desktop notifications are not available here: %w", err)
	}
	ev := broker.Event{ID: fmt.Sprintf("silo-test-%d", time.Now().UnixNano()), Phone: "your phone", Key: "test",
		Process: &msg.Process{Name: "silo-agent"}, Data: sshwire.Classification{Kind: sshwire.KindUserAuth}}
	for i, k := range []broker.EventKind{broker.EventSent, broker.EventApproved} {
		ev.Kind = k
		m, _ := notify.Text(ev)
		if err := p.Post(m); err != nil {
			return fmt.Errorf("the notification was not shown: %w", err)
		}
		if i == 0 {
			time.Sleep(notifyTestPause)
		}
	}
	e.printf("Sent a test notification (a request, then its approval).\n")
	if !cfg.NotificationsOn() {
		e.printf("Notifications for real requests are off: silo-agent notify on\n")
	}
	if runtime.GOOS == "darwin" {
		e.printf("Nothing shown? System Settings › Notifications › Silo Agent.\n")
	}
	return nil
}

// notifyTestPause lets the sample request show before its approval replaces it.
var notifyTestPause = 2 * time.Second
