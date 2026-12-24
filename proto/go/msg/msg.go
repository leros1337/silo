// Package msg defines the plaintext JSON payloads carried inside Silo
// envelopes (PROTOCOL.md §4) and the pairing link payload (§5).
package msg

import (
	"strings"

	"github.com/leros1337/silo/proto/go/proto"
)

// Sign response statuses (§4.2).
const (
	StatusApproved = "approved"
	StatusDenied   = "denied"
	StatusError    = "error"
)

// Key policies (§4.4).
const (
	// PolicyUserPresence: Face ID / Touch ID with device-passcode fallback;
	// survives biometric enrolment changes (default).
	PolicyUserPresence = "user_presence"
	// PolicyBiometry: Face ID / Touch ID only, bound to the enrolled set at
	// creation; any enrolment change invalidates the key (strict).
	PolicyBiometry = "biometry"
	// PolicyPresence: device unlocked + tap Approve; no user authentication.
	PolicyPresence = "presence"
)

// ValidPolicy reports whether p is a known key policy.
func ValidPolicy(p string) bool {
	switch p {
	case PolicyUserPresence, PolicyBiometry, PolicyPresence:
		return true
	}
	return false
}

// SignRequest is the §4.1 payload (desktop → phone).
type SignRequest struct {
	Key     proto.B64    `json:"key"`
	Data    proto.B64    `json:"data"`
	Flags   uint32       `json:"flags"`
	Expires int64        `json:"expires"`
	Ctx     *SignContext `json:"ctx,omitempty"`
	Reply   Reply        `json:"reply"`
}

// SignContext is advisory, desktop-supplied context.
type SignContext struct {
	Desktop     string       `json:"desktop,omitempty"`
	Process     *Process     `json:"process,omitempty"`
	SessionBind *SessionBind `json:"session_bind,omitempty"`
	// Local: the agent has positive evidence that the request comes from a
	// process on this desktop, not through a forwarded agent connection
	// (§4.1.2). Absent means unknown; phones never sign on their own then.
	Local bool `json:"local,omitempty"`
	// Action is the command this login runs (§4.1.1); set only by the agent's
	// per-run socket, never by its normal one.
	Action *Action `json:"action,omitempty"`
}

// Process describes the local client that asked for the signature.
type Process struct {
	PID   int      `json:"pid"`
	Name  string   `json:"name,omitempty"`
	Path  string   `json:"path,omitempty"`
	Chain []string `json:"chain,omitempty"`
}

// SessionBind is the host key an SSH connection bound itself to
// (session-bind@openssh.com).
type SessionBind struct {
	HostKey   proto.B64 `json:"host_key"`
	Forwarded bool      `json:"forwarded"`
	// Signature is the server's signature blob over the session id in `data`
	// (§4.1.2), so the phone can check HostKey itself. Set only when the bind
	// is for the session being signed.
	Signature proto.B64 `json:"signature,omitempty"`
}

// Reply tells the phone how to answer.
type Reply struct {
	Endpoints []string `json:"endpoints"`
	Relay     bool     `json:"relay"`
}

// SignResponse is the §4.2 payload (phone → desktop).
type SignResponse struct {
	Status    string    `json:"status"`
	Signature proto.B64 `json:"signature,omitempty"`
	Error     string    `json:"error,omitempty"`
}

// Fetch is the push metadata used instead of the envelope when a
// sign_request is too large for APNs (§6.3). It is unauthenticated: the phone
// only uses it to locate the envelope and checks from/id on what it fetches.
type Fetch struct {
	V         int      `json:"v"`
	From      string   `json:"from"`
	To        string   `json:"to"`
	ID        string   `json:"id"`
	Endpoints []string `json:"endpoints"`
	Relay     bool     `json:"relay"`
}

// PhoneInfo describes a phone in pair_confirm / phone_update.
type PhoneInfo struct {
	ID   string    `json:"id"`
	Name string    `json:"name"`
	KEM  proto.B64 `json:"kem"`
	Sig  proto.B64 `json:"sig"`
}

// KeyInfo is one SSH key held by a phone.
type KeyInfo struct {
	Name   string    `json:"name"`
	Blob   proto.B64 `json:"blob"`
	Policy string    `json:"policy"`
	// Timed marks a "Face ID, then timed" key (§4.4). Its Policy is
	// PolicyPresence, which is what the Secure Enclave enforces and what
	// desktops that predate the flag understand.
	Timed bool `json:"timed,omitempty"`
	// Storage is StorageSecureEnclave (also when empty) or StorageSoftware (§8.2).
	Storage string `json:"storage,omitempty"`
}

// Key storage (§4.4). An absent value means StorageSecureEnclave.
const (
	StorageSecureEnclave = "secure_enclave"
	StorageSoftware      = "software"
)

// ValidStorage reports whether s is a known key storage (empty is valid).
func ValidStorage(s string) bool {
	return s == "" || s == StorageSecureEnclave || s == StorageSoftware
}

// IsSoftware reports whether a key with storage s is a software key.
func IsSoftware(s string) bool { return s == StorageSoftware }

// SoftwareKeyLabel is how desktops describe software keys (§4.4).
const SoftwareKeyLabel = "software key, not hardware-protected"

// PairConfirm is the §4.3 payload.
type PairConfirm struct {
	Secret proto.B64 `json:"secret"`
	Phone  PhoneInfo `json:"phone"`
	Keys   []KeyInfo `json:"keys"`
	// Grant lets this desktop wake the phone through the relay (§6.5); absent
	// when the phone could not register with a relay.
	Grant *Grant `json:"grant,omitempty"`
	// Features lists optional protocol features the phone supports (e.g. FeatureAction).
	Features []string `json:"features,omitempty"`
}

// PhoneUpdate is the §4.4 payload.
type PhoneUpdate struct {
	Phone    PhoneInfo `json:"phone"`
	Keys     []KeyInfo `json:"keys"`
	Grant    *Grant    `json:"grant,omitempty"`
	Features []string  `json:"features,omitempty"`
}

// PairPayload is what the pairing link (§5) carries. The JSON tags are only
// used by the test vectors; on the wire it is the compact binary form.
type PairPayload struct {
	V         int       `json:"v"`
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	OS        string    `json:"os"`
	KEM       proto.B64 `json:"kem"`
	Sig       proto.B64 `json:"sig"`
	Endpoints []string  `json:"endpoints"`
	Relay     string    `json:"relay,omitempty"`
	Secret    proto.B64 `json:"secret"`
	Exp       int64     `json:"exp"`
}

// ParsePairURL parses a silo://p/ pairing link (see compact.go).
func ParsePairURL(s string) (PairPayload, error) {
	if !strings.HasPrefix(s, compactPrefix) {
		return PairPayload{}, errCompact
	}
	return parseCompact(s)
}

// PolicyLabel is a short human-readable description of a key policy.
func PolicyLabel(p string) string {
	switch p {
	case PolicyUserPresence:
		return "Face ID or passcode"
	case PolicyBiometry:
		return "Face ID only, strict"
	case PolicyPresence:
		return "tap to approve"
	}
	return p
}

// TimedLabel describes a timed key (§4.4).
const TimedLabel = "Face ID, then timed approval"

// KeyPolicyLabel is PolicyLabel, or TimedLabel for a timed key.
func KeyPolicyLabel(policy string, timed bool) string {
	if timed && policy == PolicyPresence {
		return TimedLabel
	}
	return PolicyLabel(policy)
}

// PairAck is the pair_ack payload (desktop -> phone, §5 step 6).
type PairAck struct {
	Status string `json:"status"`
}

// PairAck statuses.
const (
	PairAckPaired   = "paired"
	PairAckDeclined = "declined"
)

// PairRevoke is the pair_revoke payload (§4.5).
type PairRevoke struct {
	Reason string `json:"reason,omitempty"`
}

// ReasonUnpaired is the usual PairRevoke reason.
const ReasonUnpaired = "unpaired"

// RelayUpdate is the relay_update payload (desktop -> phone, §4.6): the
// desktop's new relay ("" = none) and how the phone answers (Reply.Relay
// refers to the new relay).
type RelayUpdate struct {
	Relay string `json:"relay,omitempty"`
	// Relays is the whole list, primary first (v1.2, §6.8). Absent means
	// [Relay], or none when Relay is empty too. Use List to read it.
	Relays []string `json:"relays,omitempty"`
	Reply  Reply    `json:"reply"`
}
