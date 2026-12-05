// Package msg defines the plaintext JSON payloads carried inside Silo
// envelopes (PROTOCOL.md §4) and the pairing QR payload (§5).
package msg

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"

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
}

// PhoneUpdate is the §4.4 payload.
type PhoneUpdate struct {
	Phone PhoneInfo `json:"phone"`
	Keys  []KeyInfo `json:"keys"`
	Grant *Grant    `json:"grant,omitempty"`
}

// PairPayload is the JSON inside the pairing QR code (§5).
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

// URL renders silo://pair?p=<b64u(JSON)>.
func (p PairPayload) URL() (string, error) {
	raw, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	return "silo://pair?p=" + proto.EncodeB64(raw), nil
}

var errPairURL = errors.New("msg: not a silo://pair URL")

// ParsePairURL is the inverse of PairPayload.URL.
func ParsePairURL(s string) (PairPayload, error) {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "silo" || u.Host != "pair" {
		return PairPayload{}, errPairURL
	}
	p := u.Query().Get("p")
	if p == "" {
		return PairPayload{}, errPairURL
	}
	raw, err := proto.DecodeB64(p)
	if err != nil {
		return PairPayload{}, fmt.Errorf("%w: %v", errPairURL, err)
	}
	var out PairPayload
	if err := json.Unmarshal(raw, &out); err != nil {
		return PairPayload{}, fmt.Errorf("%w: %v", errPairURL, err)
	}
	return out, nil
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
