// Package relay is the client for the Silo relay Worker (PROTOCOL.md §6.2):
// signed push requests and the desktop's inbound WebSocket.
package relay

import (
	"bytes"
	"context"
	"crypto/sha256"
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

	"github.com/leros1337/silo/agent/internal/msg"
	"github.com/leros1337/silo/agent/internal/proto"
)

// Request authentication headers.
const (
	HeaderDevice    = "X-Silo-Device"
	HeaderTimestamp = "X-Silo-Timestamp"
	HeaderSignature = "X-Silo-Signature"
	// MaxSkew is the Worker's accepted |now - ts|.
	MaxSkew = 60 * time.Second
)

var (
	ErrTokenInvalid = errors.New("relay: phone push token invalid (open Silo on the phone or re-pair)")
	ErrTooLarge     = errors.New("relay: push payload too large")
	ErrRejected     = errors.New("relay: request rejected")
	ErrAuth         = errors.New("relay: bad request signature")
)

// SigInput is the string a desktop signs for a relay request.
func SigInput(method, path, device string, ts int64, body []byte) string {
	h := sha256.Sum256(body)
	return "silo/v1/req\n" + method + "\n" + path + "\n" + device + "\n" + strconv.FormatInt(ts, 10) + "\n" + proto.EncodeB64(h[:])
}

// SignRequest adds the X-Silo-* headers to req (path only, no query).
func SignRequest(req *http.Request, id *proto.Identity, body []byte, now time.Time) error {
	ts := now.Unix()
	sig, err := id.SignRaw([]byte(SigInput(req.Method, req.URL.Path, id.ID(), ts, body)))
	if err != nil {
		return err
	}
	req.Header.Set(HeaderDevice, id.ID())
	req.Header.Set(HeaderTimestamp, strconv.FormatInt(ts, 10))
	req.Header.Set(HeaderSignature, proto.EncodeB64(sig))
	return nil
}

// VerifyRequest is the Worker-side check (used by the fake relay in
// cmd/silo-fakephone and by tests). It returns the authenticated device id.
func VerifyRequest(r *http.Request, body []byte, lookup func(device string) (*proto.Peer, bool), now time.Time) (string, error) {
	dev := r.Header.Get(HeaderDevice)
	ts, err := strconv.ParseInt(r.Header.Get(HeaderTimestamp), 10, 64)
	if err != nil {
		return "", ErrAuth
	}
	skew := now.Sub(time.Unix(ts, 0))
	if skew < -MaxSkew || skew > MaxSkew {
		return "", ErrAuth
	}
	sig, err := proto.DecodeB64(r.Header.Get(HeaderSignature))
	if err != nil {
		return "", ErrAuth
	}
	peer, ok := lookup(dev)
	if !ok || peer.ID != dev {
		return "", ErrAuth
	}
	if !peer.VerifyRaw([]byte(SigInput(r.Method, r.URL.Path, dev, ts, body)), sig) {
		return "", ErrAuth
	}
	return dev, nil
}

// Client talks to one relay Worker.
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

type pushBody struct {
	Token    string          `json:"token"`
	Env      string          `json:"env"`
	Envelope *proto.Envelope `json:"envelope,omitempty"`
	Fetch    *msg.Fetch      `json:"fetch,omitempty"`
}

// Push asks the Worker to deliver env to a phone via APNs. It returns the APNs id.
func (c *Client) Push(ctx context.Context, token, apnsEnv string, env *proto.Envelope) (string, error) {
	return c.push(ctx, pushBody{Token: token, Env: apnsEnv, Envelope: env})
}

// PushFetch sends the §6.3 fetch metadata instead of the envelope.
func (c *Client) PushFetch(ctx context.Context, token, apnsEnv string, f msg.Fetch) (string, error) {
	return c.push(ctx, pushBody{Token: token, Env: apnsEnv, Fetch: &f})
}

func (c *Client) push(ctx context.Context, pb pushBody) (string, error) {
	body, err := json.Marshal(pb)
	if err != nil {
		return "", err
	}
	code, raw, err := c.do(ctx, http.MethodPost, "/v1/push", body)
	if err != nil {
		return "", err
	}
	switch {
	case code == http.StatusOK:
		var out struct {
			APNsID string `json:"apns_id"`
		}
		_ = json.Unmarshal(raw, &out)
		return out.APNsID, nil
	case code == http.StatusGone:
		return "", ErrTokenInvalid
	case code == http.StatusRequestEntityTooLarge:
		return "", ErrTooLarge
	default:
		return "", fmt.Errorf("%w: HTTP %d: %s", ErrRejected, code, strings.TrimSpace(string(raw)))
	}
}

// Stash stores a sealed envelope in the relay for the phone to fetch
// (PUT /v1/relay/{desktopId}/stash/{id}, §6.2).
func (c *Client) Stash(ctx context.Context, env *proto.Envelope) error {
	body, err := json.Marshal(env)
	if err != nil {
		return err
	}
	code, raw, err := c.do(ctx, http.MethodPut, "/v1/relay/"+c.Identity.ID()+"/stash/"+env.ID, body)
	if err != nil {
		return err
	}
	if code != http.StatusCreated && code != http.StatusOK && code != http.StatusNoContent {
		return fmt.Errorf("%w: stash HTTP %d: %s", ErrRejected, code, strings.TrimSpace(string(raw)))
	}
	return nil
}

// do sends a signed request and returns status and (truncated) body.
func (c *Client) do(ctx context.Context, method, path string, body []byte) (int, []byte, error) {
	u, err := c.endpoint(path)
	if err != nil {
		return 0, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if err := SignRequest(req, c.Identity, body, c.now()); err != nil {
		return 0, nil, err
	}
	resp, err := c.http().Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("relay: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, raw, nil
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

func (c *Client) session(ctx context.Context, handle func(ctx context.Context, frame []byte)) error {
	u, err := c.wsURL()
	if err != nil {
		return err
	}
	pu, _ := url.Parse(u)
	// Sign with the HTTP method and path of the upgrade request.
	sigReq := &http.Request{Method: http.MethodGet, URL: &url.URL{Path: pu.Path}, Header: http.Header{}}
	if err := SignRequest(sigReq, c.Identity, nil, c.now()); err != nil {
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
