// Package notify shows desktop notifications for sign requests: when one is
// sent to the phone and when it is approved, denied, expires or fails.
package notify

import (
	"strings"
	"unicode"

	"github.com/leros1337/silo/agent/internal/broker"
	"github.com/leros1337/silo/proto/go/sshwire"
)

// Message is one notification. A later message with the same ID replaces the
// earlier one where the platform allows (the outcome replaces "sent").
type Message struct {
	ID    string
	Title string
	Body  string
	// Final: the request's outcome; nothing else follows for this ID.
	Final bool
}

// maxField caps any text taken from the request (process, key, phone names).
const maxField = 60

// Text renders e; ok is false for kinds that show nothing.
func Text(e broker.Event) (m Message, ok bool) {
	m.ID = e.ID
	phone := clean(e.Phone, "your phone")
	key := clean(e.Key, "")
	who := "an SSH client"
	if e.Process != nil && e.Process.Name != "" {
		who = clean(trimExe(e.Process.Name), who)
	}
	what := describe(e) + " from " + who
	if e.Action != nil {
		what = "Action " + clean(e.Action.Name, "") + ": " + clean(strings.Join(e.Action.Argv, " "), "")
	}
	keyPart := ""
	if key != "" {
		keyPart = " · key " + key
	}
	switch e.Kind {
	case broker.EventSent:
		m.Title, m.Body = "Approve on "+phone, what+keyPart
	case broker.EventApproved:
		m.Title = "Signed request from " + who
		if e.Action != nil {
			m.Title = "Approved action " + clean(e.Action.Name, "")
		}
		m.Body = "Using key " + key + " · approved on " + phone
		if key == "" {
			m.Body = "Approved on " + phone
		}
	case broker.EventDenied:
		m.Title, m.Body = "Denied on "+phone, what+keyPart
	case broker.EventExpired:
		m.Title, m.Body = "Request expired", phone+" did not answer · "+what
	case broker.EventCancelled:
		m.Title, m.Body = "Request cancelled", who+" closed the connection"
	case broker.EventFailed:
		m.Title, m.Body = "Request failed", "the request could not be completed"
		if e.Err != nil {
			m.Body = clip(strings.TrimPrefix(e.Err.Error(), "silo: "), 2*maxField)
		}
	default:
		return Message{}, false
	}
	m.Title = clip(m.Title, maxField+40)
	m.Final = e.Kind != broker.EventSent
	return m, true
}

// trimExe drops a Windows ".exe" suffix ("ssh.exe" reads as "ssh").
func trimExe(name string) string {
	if n := len(name); n > 4 && strings.EqualFold(name[n-4:], ".exe") {
		return name[:n-4]
	}
	return name
}

// describe names what is being signed.
func describe(e broker.Event) string {
	switch e.Data.Kind {
	case sshwire.KindUserAuth:
		if u := clean(e.Data.User, ""); u != "" {
			return "SSH login as " + u
		}
		return "SSH login"
	case sshwire.KindPAM:
		p := e.Data.PAM
		if p == nil {
			break
		}
		// The server chose all of this text; the phone shows the whole command.
		return clean(p.Service, "PAM") + " on " + clean(p.Host, "an unnamed server")
	case sshwire.KindSSHSIG:
		switch e.Data.Namespace {
		case "git":
			return "Git signature"
		case "file":
			return "File signature"
		case "":
			return "Signature"
		}
		return "Signature (" + clean(e.Data.Namespace, "") + ")"
	}
	return "Signature"
}

// clean drops control and format characters, collapses whitespace and cuts s
// to maxField; empty results fall back to def.
func clean(s, def string) string {
	var b strings.Builder
	space := false
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.IsSpace(r) {
			space = b.Len() > 0
			continue
		}
		if space {
			b.WriteByte(' ')
			space = false
		}
		b.WriteRune(r)
	}
	out := clip(b.String(), maxField)
	if out == "" {
		return def
	}
	return out
}

// clip cuts s to n runes, marking the cut with "…".
func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}
