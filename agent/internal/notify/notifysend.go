package notify

import (
	"context"
	"strconv"
	"strings"
	"sync"
)

// notifySend posts through notify-send (freedesktop notifications, Linux).
// With libnotify 0.7.9+ it prints the notification id, which the outcome
// then replaces; older versions just show a second notification.
type notifySend struct {
	bin string
	run runFunc

	mu      sync.Mutex
	ids     map[string]string // request id -> notification id, until Final
	noPrint bool              // notify-send has no --print-id
}

func newNotifySend(bin string, run runFunc) *notifySend {
	return &notifySend{bin: bin, run: run, ids: map[string]string{}}
}

func (p *notifySend) Post(m Message) error {
	p.mu.Lock()
	prev, noPrint := p.ids[m.ID], p.noPrint
	if m.Final {
		delete(p.ids, m.ID)
	}
	p.mu.Unlock()

	args := []string{"--app-name=Silo", "--icon=dialog-password"}
	if prev != "" {
		args = append(args, "--replace-id="+prev)
	}
	if !noPrint && !m.Final {
		args = append(args, "--print-id")
	}
	// "--" ends the options: the title and body may start with "-".
	args = append(args, "--", m.Title, m.Body)
	out, err := p.run(context.Background(), p.bin, args, nil)
	if err != nil && !noPrint && !m.Final && strings.Contains(err.Error(), "print-id") {
		p.mu.Lock()
		p.noPrint = true
		p.mu.Unlock()
		return p.Post(m)
	}
	if err != nil {
		return err
	}
	if id := strings.TrimSpace(string(out)); !m.Final && id != "" {
		if _, err := strconv.ParseUint(id, 10, 32); err == nil {
			p.mu.Lock()
			if len(p.ids) < 2*queueSize {
				p.ids[m.ID] = id
			}
			p.mu.Unlock()
		}
	}
	return nil
}
