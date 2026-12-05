package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/leros1337/silo/agent/internal/daemon"
	"github.com/leros1337/silo/agent/internal/pairing"
	"github.com/leros1337/silo/agent/internal/sshwire"
	"github.com/leros1337/silo/agent/internal/store"
)

func cmdPair(e *env, args []string) error {
	fs := newFlags(e, "pair")
	noQR := fs.Bool("no-qr", false, "print only the silo:// URL")
	if err := parse(fs, args); err != nil {
		return err
	}
	cfg, id, err := e.load(false)
	if err != nil {
		return err
	}
	ctx, cancel := signalContext()
	defer cancel()

	in, err := daemon.ResolveInbox(ctx, cfg, daemon.DefaultDiscover)
	if err != nil {
		fmt.Fprintf(e.stderr, "warning: no direct inbox endpoint (%v); the phone will use the relay\n", err)
	}
	if len(in.Endpoints) == 0 && cfg.RelayURL == "" {
		return errors.New("no inbox endpoint and no relay configured; set listen_addr or relay_url (silo-agent init)")
	}
	if len(in.Endpoints) > 0 {
		if _, err := firstHealthy(ctx, in.Endpoints, id.ID()); err != nil {
			fmt.Fprintf(e.stderr, "warning: the daemon is not reachable at %s (%v)\n         start `silo-agent run` first or pairing cannot complete\n",
				strings.Join(in.Endpoints, ", "), err)
		}
	}

	path := e.paths().Pairing()
	secret, sess := pairing.NewSession(time.Now())
	if err := pairing.WriteSession(path, sess); err != nil {
		return err
	}
	defer os.Remove(path)

	payload := pairing.Payload(id, cfg.Name, runtime.GOOS, in.Endpoints, cfg.RelayURL, secret, sess.Exp)
	link, err := payload.URL()
	if err != nil {
		return err
	}
	if !*noQR {
		pairing.RenderQR(e.stdout, link)
	}
	e.printf("Scan with the Silo app on your iPhone, or open this link on it:\n\n%s\n\n", link)
	e.printf("The code is single-use and expires at %s. Waiting for the phone… (Ctrl-C to cancel)\n",
		time.Unix(sess.Exp, 0).Format("15:04:05"))

	phoneID, err := pairing.Wait(ctx, path, 500*time.Millisecond, nil)
	switch {
	case errors.Is(err, pairing.ErrExpired):
		return errors.New("pairing code expired; run `silo-agent pair` again")
	case errors.Is(err, context.Canceled):
		return errors.New("pairing cancelled")
	case err != nil:
		return err
	}
	st, err := store.Open(e.paths().Phones())
	if err != nil {
		return err
	}
	p, ok := st.Get(phoneID)
	if !ok {
		e.printf("Paired with phone %s.\n", phoneID)
		return nil
	}
	e.printf("\nPaired with %q (%d key(s)):\n", p.Name, len(p.Keys))
	for _, k := range p.Keys {
		e.printf("  - %s  %s  (%s)\n", k.Name, sshwire.Fingerprint(k.Blob), k.Policy)
	}
	e.printf("\nRun `silo-agent keys` for the public keys and git/ssh setup.\n")
	return nil
}

// firstHealthy returns the first endpoint whose /v1/health answers with id.
func firstHealthy(ctx context.Context, endpoints []string, id string) (string, error) {
	c := &http.Client{Timeout: 1500 * time.Millisecond}
	var lastErr error = errors.New("no endpoints")
	for _, ep := range endpoints {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(ep, "/")+"/v1/health", nil)
		if err != nil {
			lastErr = err
			continue
		}
		resp, err := c.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		var body struct {
			OK bool   `json:"ok"`
			ID string `json:"id"`
		}
		err = json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&body)
		resp.Body.Close()
		if err == nil && body.OK && body.ID == id {
			return ep, nil
		}
		lastErr = fmt.Errorf("%s answered as a different desktop", ep)
	}
	return "", lastErr
}
