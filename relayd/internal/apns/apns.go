// Package apns is a minimal APNs provider client: token-based auth (ES256
// provider JWT, cached for 50 minutes) over HTTP/2 (PROTOCOL.md §6.2).
package apns

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	ProductionURL = "https://api.push.apple.com"
	SandboxURL    = "https://api.sandbox.push.apple.com"
	// JWTLifetime: Apple accepts provider tokens for up to an hour and
	// rejects refreshes more often than every 20 minutes.
	JWTLifetime = 50 * time.Minute
	// Expiration is how long APNs may hold an undelivered notification.
	Expiration = 60 * time.Second
)

// Config configures a Client.
type Config struct {
	KeyPEM []byte // .p8 contents (PKCS#8 EC P-256)
	KeyID  string
	TeamID string
	// BaseURL overrides the Apple hosts for both environments (tests,
	// conformance harnesses).
	BaseURL string
	// RootCAs, if set, replaces the system roots (tests).
	RootCAs *x509.CertPool
	Timeout time.Duration
	Now     func() time.Time
}

// Notification is one push.
type Notification struct {
	Token      string
	Env        string // development | production
	Topic      string
	CollapseID string
	Payload    []byte
	// PushType defaults to "alert", Priority to 10, Expiration to 60 s.
	PushType   string
	Priority   int
	Expiration time.Duration
}

// Outcome classifies an APNs answer for the relay's status mapping.
type Outcome int

const (
	OK        Outcome = iota // 200
	TokenGone                // 410, or 400 BadDeviceToken: delete the registration
	TooLarge                 // 413
	Failed                   // anything else: 502
)

// Result is APNs' answer.
type Result struct {
	Status int
	APNsID string
	Reason string
}

func (r Result) Outcome() Outcome {
	switch {
	case r.Status == http.StatusOK:
		return OK
	case r.Status == http.StatusGone, r.Status == http.StatusBadRequest && r.Reason == "BadDeviceToken":
		return TokenGone
	case r.Status == http.StatusRequestEntityTooLarge:
		return TooLarge
	}
	return Failed
}

// Client sends notifications. It is safe for concurrent use.
type Client struct {
	cfg  Config
	key  *ecdsa.PrivateKey
	http *http.Client

	mu    sync.Mutex
	jwt   string
	jwtAt time.Time
}

// ParseKey parses a .p8 key. Literal "\n" sequences (from env vars) are
// accepted.
func ParseKey(p8 []byte) (*ecdsa.PrivateKey, error) {
	p8 = bytes.ReplaceAll(p8, []byte(`\n`), []byte("\n"))
	block, _ := pem.Decode(p8)
	if block == nil {
		return nil, errors.New("apns: key is not PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("apns: parse key: %w", err)
	}
	ek, ok := k.(*ecdsa.PrivateKey)
	if !ok || ek.Curve.Params().Name != "P-256" {
		return nil, errors.New("apns: key is not an EC P-256 key")
	}
	return ek, nil
}

// New validates cfg and builds a client.
func New(cfg Config) (*Client, error) {
	if cfg.KeyID == "" || cfg.TeamID == "" {
		return nil, errors.New("apns: key id and team id are required")
	}
	key, err := ParseKey(cfg.KeyPEM)
	if err != nil {
		return nil, err
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 10 * time.Second
	}
	cfg.BaseURL = strings.TrimRight(cfg.BaseURL, "/")
	tr := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		ForceAttemptHTTP2:   true,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: cfg.RootCAs},
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     5 * time.Minute,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	return &Client{cfg: cfg, key: key, http: &http.Client{Transport: tr, Timeout: cfg.Timeout}}, nil
}

func (c *Client) base(env string) string {
	switch {
	case c.cfg.BaseURL != "":
		return c.cfg.BaseURL
	case env == "development":
		return SandboxURL
	}
	return ProductionURL
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (c *Client) token() (string, error) {
	now := c.cfg.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.jwt != "" && now.Sub(c.jwtAt) < JWTLifetime {
		return c.jwt, nil
	}
	hdr, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": c.cfg.KeyID})
	claims, _ := json.Marshal(map[string]any{"iss": c.cfg.TeamID, "iat": now.Unix()})
	input := b64(hdr) + "." + b64(claims)
	h := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, c.key, h[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	c.jwt, c.jwtAt = input+"."+b64(sig), now
	return c.jwt, nil
}

func (c *Client) resetToken() {
	c.mu.Lock()
	c.jwt = ""
	c.mu.Unlock()
}

// Send posts one notification. A non-nil error means APNs was unreachable.
func (c *Client) Send(ctx context.Context, n Notification) (Result, error) {
	jwt, err := c.token()
	if err != nil {
		return Result{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base(n.Env)+"/3/device/"+n.Token, bytes.NewReader(n.Payload))
	if err != nil {
		return Result{}, err
	}
	req.Header.Set("authorization", "bearer "+jwt)
	req.Header.Set("apns-topic", n.Topic)
	pushType, prio, exp := n.PushType, n.Priority, n.Expiration
	if pushType == "" {
		pushType = "alert"
	}
	if prio == 0 {
		prio = 10
	}
	if exp == 0 {
		exp = Expiration
	}
	req.Header.Set("apns-push-type", pushType)
	req.Header.Set("apns-priority", strconv.Itoa(prio))
	req.Header.Set("apns-expiration", strconv.FormatInt(c.cfg.Now().Add(exp).Unix(), 10))
	if n.CollapseID != "" {
		req.Header.Set("apns-collapse-id", n.CollapseID)
	}
	req.Header.Set("content-type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return Result{}, err
	}
	defer resp.Body.Close()
	res := Result{Status: resp.StatusCode, APNsID: resp.Header.Get("apns-id")}
	if resp.StatusCode != http.StatusOK {
		var body struct {
			Reason string `json:"reason"`
		}
		_ = json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&body)
		res.Reason = body.Reason
		if resp.StatusCode == http.StatusForbidden &&
			(body.Reason == "ExpiredProviderToken" || body.Reason == "InvalidProviderToken") {
			c.resetToken()
		}
	}
	return res, nil
}

type alert struct {
	Title string `json:"title"`
	Body  string `json:"body"`
}

type aps struct {
	Alert             alert  `json:"alert"`
	MutableContent    int    `json:"mutable-content"`
	InterruptionLevel string `json:"interruption-level"`
	Sound             string `json:"sound"`
	ThreadID          string `json:"thread-id"`
}

// BuildPayload renders the §6.2 push JSON with value under key ("silo" or
// "silo_fetch").
func BuildPayload(key string, value any) ([]byte, error) {
	a, err := marshal(aps{
		Alert:          alert{Title: "Silo", Body: "Signature request — tap to review"},
		MutableContent: 1, InterruptionLevel: "time-sensitive", Sound: "default", ThreadID: "silo",
	})
	if err != nil {
		return nil, err
	}
	v, err := marshal(value)
	if err != nil {
		return nil, err
	}
	k, _ := json.Marshal(key)
	out := make([]byte, 0, len(a)+len(v)+len(k)+16)
	out = append(out, `{"aps":`...)
	out = append(out, a...)
	out = append(out, ',')
	out = append(out, k...)
	out = append(out, ':')
	out = append(out, v...)
	return append(out, '}'), nil
}

func marshal(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// ClaimPayload is the background push for a §6.5 token claim.
func ClaimPayload(nonce string) []byte {
	n, _ := json.Marshal(nonce)
	return []byte(`{"aps":{"content-available":1},"silo_claim":{"nonce":` + string(n) + `}}`)
}
