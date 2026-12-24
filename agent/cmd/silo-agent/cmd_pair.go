package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/leros1337/silo/agent/internal/fsutil"
	"io"
	"net/http"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/leros1337/silo/agent/internal/daemon"
	"github.com/leros1337/silo/agent/internal/pairing"
	"github.com/leros1337/silo/agent/internal/store"
	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/sshwire"
	"golang.org/x/term"
	"os/exec"
)

func cmdPair(e *env, args []string) error {
	fs := newFlags(e, "pair")
	noQR := fs.Bool("no-qr", false, "print only the silo:// URL")
	pngQR := fs.Bool("png", false, "open the QR code as an image with the Silo logo instead of drawing it in the terminal")
	autoYes := fs.Bool("yes", false, "confirm the phone without asking (for scripts; prints a warning)")
	if err := parse(fs, args); err != nil {
		return err
	}
	if !*autoYes && !e.isTTY {
		return errors.New("stdin is not a terminal: pairing asks you to compare the code shown on the phone. " +
			"Run `silo-agent pair` in a terminal, or pass --yes for unattended setups")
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
			fmt.Fprintf(e.stderr, "warning: the daemon is not reachable at %s (%v)\n         run `silo-agent start` first or pairing cannot complete\n",
				strings.Join(in.Endpoints, ", "), err)
		}
	}

	path := e.paths().Pairing()
	secret, sess := pairing.NewSession(time.Now())
	if err := pairing.WriteSession(path, sess); err != nil {
		return err
	}
	defer func() { _ = fsutil.Remove(path) }()

	// One endpoint keeps the QR small; the phone gets the live list with every request.
	payload := pairing.Payload(id, cfg.Name, runtime.GOOS, pairing.QREndpoints(in.Endpoints), cfg.RelayURL, secret, sess.Exp)
	link, err := payload.URL()
	if err != nil {
		return err
	}
	e.printf("Desktop %q, fingerprint %s\n", cfg.Name, msg.Fingerprint(id.SigPublic()))
	e.printf("Check that your phone shows this fingerprint before you tap Pair.\n\n")
	if !*noQR {
		if *pngQR {
			file, err := showQRImage(link)
			if err != nil {
				fmt.Fprintf(e.stderr, "warning: could not show the QR image (%v); drawing it here instead\n", err)
				pairing.RenderQR(e.stdout, link)
			} else {
				defer os.Remove(file)
				e.printf("QR code image: %s\n\n", file)
			}
		} else {
			pairing.RenderQR(e.stdout, link)
			if !qrFitsTerminal(e, link) {
				e.printf("(The QR code is wider than this terminal: widen it, or run `silo-agent pair --png` for an image.)\n")
			}
		}
	}
	e.printf("Scan with the Silo app on your iPhone, or open this link on it:\n\n%s\n\n", link)
	e.printf("The code is single-use and expires at %s. Waiting for the phone… (Ctrl-C to cancel)\n\n",
		time.Unix(sess.Exp, 0).Format("15:04:05"))

	cand, ok, err := pairing.AwaitAndConfirm(ctx, pairing.PromptOptions{Path: path, Secret: secret, DesktopID: id.ID(),
		In: e.stdin, Out: e.stdout, AutoYes: *autoYes})
	switch {
	case errors.Is(err, pairing.ErrExpired):
		return errors.New("pairing code expired; run `silo-agent pair` again")
	case errors.Is(err, context.Canceled):
		return errors.New("pairing cancelled")
	case errors.Is(err, pairing.ErrNotAwaiting):
		return errors.New("the daemon gave up waiting for your answer; nothing was paired")
	case err != nil:
		return err
	case !ok:
		return errors.New("pairing declined; nothing was paired")
	}

	// The daemon stores the confirmed phone (it is the only writer).
	st, err := store.Open(e.paths().Phones())
	if err != nil {
		return err
	}
	deadline := time.Now().Add(15 * time.Second)
	var p store.Phone
	for {
		if got, found := st.Get(cand.ID); found && got.PairedAt.Unix() >= sess.Created {
			p = got
			break
		}
		if time.Now().After(deadline) {
			return errors.New("confirmed, but the daemon did not store the phone; is `silo-agent start` running?")
		}
		time.Sleep(200 * time.Millisecond)
	}
	e.printf("\nPaired with %q (fingerprint %s), %d key(s):\n", p.Name, msg.Fingerprint(p.Sig), len(p.Keys))
	for _, k := range p.Keys {
		e.printf("  - %s  %s  (%s)\n", k.Name, sshwire.Fingerprint(k.Blob), keyLabel(k.Policy, k.Timed, k.Storage))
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

// qrFitsTerminal reports whether the half-block QR for link fits the terminal
// width. Unknown width (not a TTY) counts as fitting.
func qrFitsTerminal(e *env, link string) bool {
	if !e.isTTY {
		return true
	}
	cols, _, err := term.GetSize(int(os.Stdout.Fd()))
	if err != nil || cols <= 0 {
		return true
	}
	n, err := pairing.QRSize(link)
	if err != nil {
		return true
	}
	return pairing.QRFits(n, cols)
}

// showQRImage writes the QR as a PNG to a temp file and opens it (macOS:
// Preview; Linux: xdg-open; Windows: the default viewer). It returns the path.
func showQRImage(link string) (string, error) {
	raw, err := pairing.QRPNG(link)
	if err != nil {
		return "", err
	}
	f, err := os.CreateTemp("", "silo-pair-*.png")
	if err != nil {
		return "", err
	}
	if _, err := f.Write(raw); err != nil {
		f.Close()
		os.Remove(f.Name())
		return "", err
	}
	f.Close()
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", f.Name())
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", f.Name())
	default:
		cmd = exec.Command("xdg-open", f.Name())
	}
	if err := cmd.Start(); err != nil {
		return f.Name(), nil // the path is printed; the user can open it
	}
	go func() { _ = cmd.Wait() }()
	return f.Name(), nil
}
