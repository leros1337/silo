package notify

import (
	"context"
	"log/slog"

	"github.com/leros1337/silo/agent/internal/broker"
)

// Poster shows a notification on this platform.
type Poster interface {
	Post(Message) error
}

// queueSize bounds notifications waiting to be shown; more are dropped.
const queueSize = 32

// Notifier turns broker events into notifications, posting them in order on
// its own goroutine so signing never waits for the desktop.
type Notifier struct {
	post Poster
	log  *slog.Logger
	ch   chan Message
}

// New returns a Notifier posting through p; call Run to start it.
func New(p Poster, log *slog.Logger) *Notifier {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Notifier{post: p, log: log, ch: make(chan Message, queueSize)}
}

// Event queues the notification for e (broker.Config.OnEvent). It never
// blocks: when the queue is full the notification is dropped. Safe on nil.
func (n *Notifier) Event(e broker.Event) {
	if n == nil {
		return
	}
	m, ok := Text(e)
	if !ok {
		return
	}
	select {
	case n.ch <- m:
	default:
		n.log.Debug("notification dropped: queue full", "req", e.ID)
	}
}

// Run posts queued notifications until ctx ends.
func (n *Notifier) Run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case m := <-n.ch:
			if err := n.post.Post(m); err != nil {
				n.log.Debug("notification not shown", "err", err)
			}
		}
	}
}
