package e2e

import (
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/leros1337/silo/agent/internal/config"
	"github.com/leros1337/silo/agent/internal/daemon"
	"github.com/leros1337/silo/agent/internal/notify"
	"github.com/leros1337/silo/agent/internal/testphone"
	"github.com/leros1337/silo/proto/go/msg"
)

type posted struct {
	mu   sync.Mutex
	msgs []notify.Message
}

func (p *posted) Post(m notify.Message) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.msgs = append(p.msgs, m)
	return nil
}

func (p *posted) wait(t *testing.T, n int) []notify.Message {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		p.mu.Lock()
		got := slices.Clone(p.msgs)
		p.mu.Unlock()
		if len(got) >= n {
			return got
		}
	}
	t.Fatalf("fewer than %d notifications", n)
	return nil
}

// A request through the agent socket shows "sent" and then its outcome on
// the desktop, under one id; with notifications off, nothing.
func TestDesktopNotifications(t *testing.T) {
	p := &posted{}
	e := startFull(t, 10*time.Second, directPush, "", func(o *daemon.Options) { o.Notifications = p })
	e.pair()
	c, closeFn := e.client()
	defer closeFn()
	if _, err := c.Sign(e.pub(), []byte("x")); err != nil {
		t.Fatal(err)
	}
	e.phone.Decide = func(msg.SignRequest) testphone.Decision { return testphone.Deny }
	if _, err := c.Sign(e.pub(), []byte("y")); err == nil {
		t.Fatal("denied request succeeded")
	}
	got := p.wait(t, 4)
	if !strings.HasPrefix(got[0].Title, "Approve on ") || !strings.HasPrefix(got[1].Title, "Signed request from ") ||
		got[0].ID != got[1].ID || got[0].Final || !got[1].Final ||
		!strings.HasPrefix(got[2].Title, "Approve on ") || !strings.HasPrefix(got[3].Title, "Denied on ") || got[2].ID == got[0].ID {
		t.Fatalf("%+v", got)
	}
	if !strings.Contains(got[1].Body, "Using key test key") {
		t.Fatalf("body %q", got[1].Body)
	}

	off := &posted{}
	e = startFull(t, 10*time.Second, directPush, "", func(o *daemon.Options) { o.Notifications = off },
		func(c *config.Config) { c.SetNotifications(false) })
	e.pair()
	c2, close2 := e.client()
	defer close2()
	if _, err := c2.Sign(e.pub(), []byte("x")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if len(off.msgs) != 0 {
		t.Fatalf("notifications while off: %+v", off.msgs)
	}
}
