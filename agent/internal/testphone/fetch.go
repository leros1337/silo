package testphone

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/proto"
)

// StashURL is the relay stash URL for one envelope.
func StashURL(relay, desktopID, id string) string {
	return strings.TrimRight(relay, "/") + "/v1/relay/" + desktopID + "/stash/" + id
}

// errFinal marks a 4xx answer: stop, no fallback (PROTOCOL.md §6.2).
var errFinal = errors.New("testphone: fetch rejected")

func getEnvelope(ctx context.Context, c *http.Client, url string) (*proto.Envelope, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode >= 500:
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	case resp.StatusCode >= 400:
		return nil, fmt.Errorf("%w: HTTP %d", errFinal, resp.StatusCode)
	}
	var env proto.Envelope
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&env); err != nil {
		return nil, err
	}
	return &env, nil
}

// FetchEnvelope implements the phone side of the fetch path (§6.3): the
// desktop outbox endpoints in order, then the relay stash if f.Relay. A
// connection error or 5xx moves on; a 4xx is final. The envelope must match
// the fetch metadata (from, id).
func FetchEnvelope(ctx context.Context, f msg.Fetch, relay string) (*proto.Envelope, string, error) {
	var relays []string
	if relay != "" {
		relays = []string{relay}
	}
	return FetchEnvelopeVia(ctx, f, relays)
}

// FetchEnvelopeVia is FetchEnvelope with the desktop's relay list (§6.8):
// after the endpoints, the stash at each relay in order.
func FetchEnvelopeVia(ctx context.Context, f msg.Fetch, relays []string) (*proto.Envelope, string, error) {
	direct := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DialContext: (&dialer{timeout: 2 * time.Second}).DialContext,
	}}
	var sources [][2]string // via, url
	for _, ep := range f.Endpoints {
		sources = append(sources, [2]string{ep, strings.TrimRight(ep, "/") + "/v1/outbox/" + f.ID})
	}
	if f.Relay {
		for _, relay := range relays {
			u := StashURL(relay, f.From, f.ID)
			sources = append(sources, [2]string{u, u})
		}
	}
	lastErr := errors.New("testphone: nowhere to fetch from")
	for _, s := range sources {
		env, err := getEnvelope(ctx, direct, s[1])
		if errors.Is(err, errFinal) {
			return nil, s[0], err
		}
		if err != nil {
			lastErr = err
			continue
		}
		if env.From != f.From || env.ID != f.ID || env.Kind != proto.KindSignRequest {
			return nil, s[0], errors.New("testphone: fetched envelope does not match the fetch metadata")
		}
		return env, s[0], nil
	}
	return nil, "", lastErr
}

// HandleFetch fetches a large sign_request announced by a fetch push and
// answers it like HandleSignRequest. It returns the response envelope (nil
// for Ignore), the request and where the envelope came from.
func (p *Phone) HandleFetch(ctx context.Context, f msg.Fetch) (*proto.Envelope, msg.SignRequest, string, error) {
	d := p.Desktop(f.From)
	if d == nil {
		return nil, msg.SignRequest{}, "", ErrUnknownDesktop
	}
	if f.To != p.ID() {
		return nil, msg.SignRequest{}, "", errors.New("testphone: fetch is for another phone")
	}
	env, via, err := FetchEnvelopeVia(ctx, f, d.RelayList())
	if err != nil {
		return nil, msg.SignRequest{}, via, err
	}
	resp, req, err := p.HandleSignRequest(env)
	return resp, req, via, err
}
