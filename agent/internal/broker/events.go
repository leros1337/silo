package broker

import (
	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/sshwire"
)

// EventKind is a step in a sign request's life, for desktop notifications.
type EventKind string

const (
	// EventSent: the phone was woken and the request waits for it.
	EventSent EventKind = "sent"
	// EventApproved: the phone signed and the signature checked out.
	EventApproved EventKind = "approved"
	// EventDenied: the user denied the request on the phone.
	EventDenied EventKind = "denied"
	// EventExpired: the phone did not answer in time.
	EventExpired EventKind = "expired"
	// EventCancelled: the SSH client hung up while waiting.
	EventCancelled EventKind = "cancelled"
	// EventFailed: the push failed, the phone reported an error or returned a
	// bad signature, or the request was aborted (Err says which).
	EventFailed EventKind = "failed"
)

// Event describes one step of a sign request. Every request that reaches the
// push reports exactly one outcome; it is preceded by EventSent when the
// push succeeded.
type Event struct {
	Kind EventKind
	// ID is the request id, the same for every event of one request.
	ID      string
	Phone   string
	Key     string
	Process *msg.Process
	Action  *msg.Action
	// Data says what is being signed (an SSH login, a git signature, ...).
	Data sshwire.Classification
	Err  error
}

// emit reports e to the configured hook; it must not block.
func (b *Broker) emit(e Event) {
	if b.onEvent != nil {
		b.onEvent(e)
	}
}
