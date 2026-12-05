package testphone

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/leros1337/silo/proto/go/relayapi"
)

// DefaultTopic is the official app's bundle id.
const DefaultTopic = "com.leros1337.silo"

// phoneRequest sends a phone-authenticated request to a relay.
func (p *Phone) phoneRequest(ctx context.Context, relay, method, path string, v any) error {
	body, err := json.Marshal(v)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(relay, "/")+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if err := relayapi.Sign(req, p.Identity, body, p.now()); err != nil {
		return err
	}
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("testphone: %s %s: HTTP %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return nil
}

// Register stores this phone's push token at the relay (POST /v1/phones, §6.5).
func (p *Phone) Register(ctx context.Context, relay string) error {
	return p.phoneRequest(ctx, relay, http.MethodPost, "/v1/phones",
		relayapi.PhoneRegistration{Token: p.APNs, Env: p.APNsEnv, Topic: p.Topic})
}

// Revoke rejects every grant issued so far to desktopID (POST
// /v1/phones/revoke). A later re-pair issues a grant with a newer iat.
func (p *Phone) Revoke(ctx context.Context, relay, desktopID string) error {
	return p.phoneRequest(ctx, relay, http.MethodPost, "/v1/phones/revoke",
		relayapi.Revoke{Desktop: desktopID, Before: p.now().Unix() + 1})
}

// Unregister removes the phone's registration (DELETE /v1/phones).
func (p *Phone) Unregister(ctx context.Context, relay string) error {
	return p.phoneRequest(ctx, relay, http.MethodDelete, "/v1/phones", struct{}{})
}
