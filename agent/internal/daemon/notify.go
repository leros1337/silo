package daemon

import (
	"log/slog"
	"testing"

	"github.com/leros1337/silo/agent/internal/notify"
)

// newNotifier builds the desktop notifier: o.Notifications if set, else the
// platform's when config.json has notifications on. Nil means none.
func newNotifier(o Options, log *slog.Logger) *notify.Notifier {
	if !o.Config.NotificationsOn() {
		log.Info("desktop notifications off", "on", "silo-agent notify on")
		return nil
	}
	p := o.Notifications
	if p == nil && testing.Testing() {
		return nil // tests post only through their own poster
	}
	if p == nil {
		var err error
		if p, err = notify.Platform(); err != nil {
			log.Warn("desktop notifications unavailable", "err", err)
			return nil
		}
	}
	return notify.New(p, log)
}
