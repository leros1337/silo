// Package relay is the desktop's client for the Silo relay (PROTOCOL.md
// §6.2–§6.5): grant-carrying pushes, the stash, relay info and the inbound
// WebSocket. Request signing is relayapi.Sign (X-Silo-Key headers).
package relay

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"

	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/proto"
	"github.com/leros1337/silo/proto/go/relayapi"
)

var (
	ErrGrantRejected = errors.New("relay: push grant rejected (re-pair or open Silo on the phone)")
	ErrNotRegistered = errors.New("relay: phone not registered with the relay (open Silo on the phone)")
	ErrTokenInvalid  = errors.New("relay: the phone's push token is gone (open Silo on the phone)")
	ErrTooLarge      = errors.New("relay: push payload too large")
	ErrRateLimited   = errors.New("relay: rate limited")
	ErrRejected      = errors.New("relay: request rejected")
	ErrUnauthorized  = errors.New("relay: unauthorized (on a private relay, ask its operator to allow this desktop id)")
)

// RateLimitError is a 429 with the relay's Retry-After.
type RateLimitError struct{ RetryAfter time.Duration }

func (e *RateLimitError) Error() string {
	if e.RetryAfter > 0 {
		return fmt.Sprintf("relay: rate limited (retry after %s)", e.RetryAfter)
	}
	return "relay: rate limited"
}

func (e *RateLimitError) Unwrap() error { return ErrRateLimited }

// HTTPError is a relay answer without a more specific error above (5xx, 400,
// other 4xx). It is an ErrRejected.
type HTTPError struct {
	Op     string // "push", "stash"
	Code   int
	Detail string
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("%v: %s HTTP %d: %s", ErrRejected, e.Op, e.Code, e.Detail)
}

func (e *HTTPError) Unwrap() error { return ErrRejected }

// Client talks to one relay.
type Client struct {
	BaseURL  string
	Identity *proto.Identity
	HTTP     *http.Client
	Now      func() time.Time
	Log      *slog.Logger
	// Reconnect backoff bounds (defaults 1s / 60s).
	MinBackoff, MaxBackoff time.Duration
	// PingInterval keeps the WebSocket alive (default 30s).
	PingInterval time.Duration
	// OnConnect, if set, runs after each successful (re)connect.
	OnConnect func()
	// OnDisconnect, if set, runs when a connected WebSocket drops.
	OnDisconnect func(err error)
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Client) log() *slog.Logger {
	if c.Log != nil {
		return c.Log
	}
	return slog.New(slog.DiscardHandler)
}

func (c *Client) http() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 15 * time.Second}
}

// Push wakes phoneID with the envelope inline.
func (c *Client) Push(ctx context.Context, phoneID string, grant msg.Grant, env *proto.Envelope) (string, error) {
	return c.push(ctx, relayapi.Push{Phone: phoneID, Grant: grant, Envelope: env})
}

// PushFetch wakes phoneID with §6.3 fetch metadata instead of the envelope.
func (c *Client) PushFetch(ctx context.Context, phoneID string, grant msg.Grant, f msg.Fetch) (string, error) {
	return c.push(ctx, relayapi.Push{Phone: phoneID, Grant: grant, Fetch: &f})
}

func (c *Client) push(ctx context.Context, p relayapi.Push) (string, error) {
	body, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	code, hdr, raw, err := c.do(ctx, http.MethodPost, "/v1/push", body, true)
	if err != nil {
		return "", err
	}
	if code != http.StatusOK {
		return "", statusError("push", code, hdr, raw)
	}
	var out relayapi.PushResult
	_ = json.Unmarshal(raw, &out)
	return out.APNsID, nil
}

// statusError maps a relay error status (§6.2) to an error.
func statusError(op string, code int, hdr http.Header, raw []byte) error {
	switch code {
	case http.StatusUnauthorized:
		return ErrUnauthorized
	case http.StatusForbidden:
		return ErrGrantRejected
	case http.StatusNotFound:
		return ErrNotRegistered
	case http.StatusGone:
		return ErrTokenInvalid
	case http.StatusRequestEntityTooLarge:
		return ErrTooLarge
	case http.StatusTooManyRequests:
		return &RateLimitError{RetryAfter: retryAfter(hdr.Get("Retry-After"))}
	}
	detail := strings.TrimSpace(string(raw))
	var e relayapi.Error
	if json.Unmarshal(raw, &e) == nil && e.Error != "" {
		detail = e.Error
	}
	return &HTTPError{Op: op, Code: code, Detail: detail}
}

func retryAfter(v string) time.Duration {
	if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 0 {
		return time.Duration(n) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		return max(0, time.Until(t).Round(time.Second))
	}
	return 0
}

// Stash stores a sealed envelope in the relay for the phone to fetch
// (PUT /v1/relay/{desktopId}/stash/{id}, §6.2).
func (c *Client) Stash(ctx context.Context, env *proto.Envelope) error {
	body, err := json.Marshal(env)
	if err != nil {
		return err
	}
	code, hdr, raw, err := c.do(ctx, http.MethodPut, "/v1/relay/"+c.Identity.ID()+"/stash/"+env.ID, body, true)
	if err != nil {
		return err
	}
	if code != http.StatusCreated && code != http.StatusOK && code != http.StatusNoContent {
		// Mapped like push answers, so failover (§6.8) treats them alike.
		err := statusError("stash", code, hdr, raw)
		var he *HTTPError
		if errors.As(err, &he) {
			return err // already names the stash
		}
		return fmt.Errorf("stash HTTP %d: %w", code, err)
	}
	return nil
}

// Info fetches GET /v1/info (unauthenticated).
func (c *Client) Info(ctx context.Context) (relayapi.Info, error) {
	code, _, raw, err := c.do(ctx, http.MethodGet, "/v1/info", nil, false)
	if err != nil {
		return relayapi.Info{}, err
	}
	if code != http.StatusOK {
		return relayapi.Info{}, fmt.Errorf("%w: info HTTP %d", ErrRejected, code)
	}
	var info relayapi.Info
	if err := json.Unmarshal(raw, &info); err != nil || info.V == 0 {
		return relayapi.Info{}, fmt.Errorf("%w: malformed /v1/info", ErrRejected)
	}
	return info, nil
}

// do sends a request (signed when sign is set) and returns status, headers
// and the (truncated) body.
func (c *Client) do(ctx context.Context, method, path string, body []byte, sign bool) (int, http.Header, []byte, error) {
	u, err := c.endpoint(path)
	if err != nil {
		return 0, nil, nil, err
	}
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return 0, nil, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if sign {
		if err := relayapi.Sign(req, c.Identity, body, c.now()); err != nil {
			return 0, nil, nil, err
		}
	}
	resp, err := c.http().Do(req)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("relay: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	return resp.StatusCode, resp.Header, raw, nil
}

func (c *Client) endpoint(path string) (string, error) {
	u, err := url.Parse(strings.TrimRight(c.BaseURL, "/"))
	if err != nil {
		return "", err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("relay: unsupported URL scheme %q", u.Scheme)
	}
	u.Path += path
	u.RawQuery = ""
	return u.String(), nil
}

func (c *Client) wsURL() (string, error) {
	s, err := c.endpoint("/v1/relay/" + c.Identity.ID() + "/ws")
	if err != nil {
		return "", err
	}
	if rest, ok := strings.CutPrefix(s, "https://"); ok {
		return "wss://" + rest, nil
	}
	return "ws://" + strings.TrimPrefix(s, "http://"), nil
}

// backoff returns the sleep before reconnect attempt n (0-based): exponential
// with "equal jitter" in [d/2, d].
func (c *Client) backoff(n int) time.Duration {
	lo, hi := c.MinBackoff, c.MaxBackoff
	if lo <= 0 {
		lo = time.Second
	}
	if hi <= 0 {
		hi = time.Minute
	}
	d := hi
	if n < 30 && lo<<n < hi {
		d = lo << n
	}
	return d/2 + rand.N(d/2+1)
}

// RunWebSocket keeps GET /v1/relay/{id}/ws connected until ctx ends, handing
// each text frame to handle. It returns ctx.Err().
func (c *Client) RunWebSocket(ctx context.Context, handle func(ctx context.Context, frame []byte)) error {
	attempt := 0
	for {
		start := time.Now()
		err := c.session(ctx, handle)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if time.Since(start) > 30*time.Second {
			attempt = 0 // the connection was healthy for a while
		}
		d := c.backoff(attempt)
		attempt++
		c.log().Warn("relay websocket disconnected", "err", err, "retry_in", d.Round(time.Millisecond))
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(d):
		}
	}
}

func (c *Client) session(ctx context.Context, handle func(ctx context.Context, frame []byte)) (err error) {
	u, err := c.wsURL()
	if err != nil {
		return err
	}
	pu, _ := url.Parse(u)
	// Sign with the HTTP method and path of the upgrade request.
	sigReq := &http.Request{Method: http.MethodGet, URL: &url.URL{Path: pu.Path}, Header: http.Header{}}
	if err := relayapi.Sign(sigReq, c.Identity, nil, c.now()); err != nil {
		return err
	}
	dialCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	conn, resp, err := websocket.Dial(dialCtx, u, &websocket.DialOptions{HTTPHeader: sigReq.Header, HTTPClient: c.HTTP})
	cancel()
	if err != nil {
		if resp != nil {
			return fmt.Errorf("dial: HTTP %d: %w", resp.StatusCode, err)
		}
		return fmt.Errorf("dial: %w", err)
	}
	defer conn.CloseNow()
	conn.SetReadLimit(128 << 10)
	c.log().Info("relay websocket connected")
	if c.OnConnect != nil {
		c.OnConnect()
	}
	if c.OnDisconnect != nil {
		defer func() { c.OnDisconnect(err) }()
	}

	sctx, stop := context.WithCancel(ctx)
	defer stop()
	go c.pinger(sctx, conn)
	for {
		typ, data, err := conn.Read(sctx)
		if err != nil {
			return err
		}
		if typ != websocket.MessageText {
			continue
		}
		handle(sctx, data)
	}
}

func (c *Client) pinger(ctx context.Context, conn *websocket.Conn) {
	iv := c.PingInterval
	if iv <= 0 {
		iv = 30 * time.Second
	}
	t := time.NewTicker(iv)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			err := conn.Ping(pctx)
			cancel()
			if err != nil {
				_ = conn.CloseNow()
				return
			}
		}
	}
}
