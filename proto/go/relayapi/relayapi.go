// Package relayapi holds the relay wire contract shared by silo-agent, the
// iOS app's reference vectors, relayd and the conformance suite
// (PROTOCOL.md §6.2–§6.7): device request authentication and the JSON bodies.
package relayapi

import (
	"crypto/sha256"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/proto"
)

const (
	HeaderDevice    = "X-Silo-Device"
	HeaderKey       = "X-Silo-Key"
	HeaderTimestamp = "X-Silo-Timestamp"
	HeaderSignature = "X-Silo-Signature"

	// ClockWindow is the accepted |now - X-Silo-Timestamp|.
	ClockWindow = 60 * time.Second
	// MaxEnvelopeBody bounds relay POST / stash bodies.
	MaxEnvelopeBody = 64 << 10
	// MaxAPNsPayload is Apple's limit for the push JSON.
	MaxAPNsPayload = 4096
	// StashTTL is how long stashed envelopes live.
	StashTTL = 120 * time.Second
	// StashMaxPerDesktop bounds stash entries per desktop.
	StashMaxPerDesktop = 16
)

// ErrUnauthorized is returned for every authentication failure.
var ErrUnauthorized = errors.New("unauthorized")

// SigningString builds the string a device signs for one request.
func SigningString(method, path, device string, ts int64, body []byte) string {
	h := sha256.Sum256(body)
	return "silo/v1/req\n" + method + "\n" + path + "\n" + device + "\n" +
		strconv.FormatInt(ts, 10) + "\n" + proto.EncodeB64(h[:])
}

// Sign adds the X-Silo-* headers for id to r. The signature covers the URL
// path (no query), so it must be called after the URL is final.
func Sign(r *http.Request, id *proto.Identity, body []byte, now time.Time) error {
	ts := now.Unix()
	sig, err := id.SignRaw([]byte(SigningString(r.Method, r.URL.Path, id.ID(), ts, body)))
	if err != nil {
		return err
	}
	r.Header.Set(HeaderDevice, id.ID())
	r.Header.Set(HeaderKey, proto.EncodeB64(id.SigPublic()))
	r.Header.Set(HeaderTimestamp, strconv.FormatInt(ts, 10))
	r.Header.Set(HeaderSignature, proto.EncodeB64(sig))
	return nil
}

// Verify authenticates a device request and returns its device id and
// signing public key (x963). Every failure is ErrUnauthorized.
func Verify(r *http.Request, body []byte, now time.Time) (device string, sigPub []byte, err error) {
	device = r.Header.Get(HeaderDevice)
	keyB64 := r.Header.Get(HeaderKey)
	tsStr := r.Header.Get(HeaderTimestamp)
	sigB64 := r.Header.Get(HeaderSignature)
	if device == "" || keyB64 == "" || tsStr == "" || sigB64 == "" || len(tsStr) > 12 {
		return "", nil, ErrUnauthorized
	}
	ts, perr := strconv.ParseInt(tsStr, 10, 64)
	if perr != nil || ts <= 0 {
		return "", nil, ErrUnauthorized
	}
	skew := now.Sub(time.Unix(ts, 0))
	if skew < 0 {
		skew = -skew
	}
	if skew > ClockWindow {
		return "", nil, ErrUnauthorized
	}
	pub, derr := proto.DecodeB64(keyB64)
	if derr != nil || len(pub) != 65 || proto.DeviceID(pub) != device {
		return "", nil, ErrUnauthorized
	}
	sig, derr := proto.DecodeB64(sigB64)
	if derr != nil || len(sig) != 64 {
		return "", nil, ErrUnauthorized
	}
	if !proto.VerifyRawX963(pub, []byte(SigningString(r.Method, r.URL.Path, device, ts, body)), sig) {
		return "", nil, ErrUnauthorized
	}
	return device, pub, nil
}

// Info is GET /v1/info.
type Info struct {
	V          int      `json:"v"`
	Impl       string   `json:"impl"`
	Version    string   `json:"version"`
	Mode       string   `json:"mode"` // public | private
	Push       string   `json:"push"` // direct | upstream | none
	Upstream   string   `json:"upstream,omitempty"`
	APNsTopics []string `json:"apns_topics"`
	StashTTL   int      `json:"stash_ttl"`
}

const (
	ModePublic   = "public"
	ModePrivate  = "private"
	PushDirect   = "direct"
	PushUpstream = "upstream"
	PushNone     = "none"
)

// PhoneRegistration is POST /v1/phones.
type PhoneRegistration struct {
	Token string `json:"token"`
	Env   string `json:"env"` // development | production
	Topic string `json:"topic"`
}

// Revoke is POST /v1/phones/revoke.
type Revoke struct {
	Desktop string `json:"desktop"`
	Before  int64  `json:"before"`
}

// Push is POST /v1/push. Exactly one of Envelope / Fetch is set.
type Push struct {
	Phone    string          `json:"phone"`
	Grant    msg.Grant       `json:"grant"`
	Envelope *proto.Envelope `json:"envelope,omitempty"`
	Fetch    *msg.Fetch      `json:"fetch,omitempty"`
}

// PushResult is the 200 body of POST /v1/push.
type PushResult struct {
	APNsID string `json:"apns_id"`
}

// Error is every non-2xx JSON body.
type Error struct {
	Error string `json:"error"`
}
