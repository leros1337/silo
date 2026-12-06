// Package pairing implements the desktop side of PROTOCOL.md §5.
//
// The `silo-agent pair` CLI creates a session (pairing.json, mode 0600,
// holding only SHA-256(secret)) and shows the QR code. The session is a small
// state machine shared by the daemon and the CLI:
//
//	pending --pair_confirm--> awaiting_confirmation --CLI--> confirmed | declined
//	                                               \--125 s--> expired
//
// The daemon's Coordinator moves pending -> awaiting (inbox), watches for the
// CLI's decision, and is the only writer of phones.json.
package pairing

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/mdp/qrterminal/v3"

	"github.com/leros1337/silo/agent/internal/fsutil"
	"github.com/leros1337/silo/agent/internal/store"
	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/proto"
)

const (
	// TTL is how long a pairing secret accepts pair_confirm.
	TTL = 5 * time.Minute
	// HoldTimeout bounds the wait for the human decision after pair_confirm.
	HoldTimeout = 125 * time.Second
	// PromptTimeout is how long `silo-agent pair` waits for y/N.
	PromptTimeout = 120 * time.Second
)

// State is the session state.
type State string

const (
	StatePending   State = "pending"
	StateAwaiting  State = "awaiting_confirmation"
	StateConfirmed State = "confirmed"
	StateDeclined  State = "declined"
	StateExpired   State = "expired"
)

var (
	ErrNoSession   = errors.New("pairing: no pairing session in progress")
	ErrBadSecret   = errors.New("pairing: secret does not match")
	ErrExpired     = errors.New("pairing: pairing code expired")
	ErrUsed        = errors.New("pairing: pairing code already used")
	ErrNotAwaiting = errors.New("pairing: no pairing awaiting confirmation")
)

// Session is pairing.json.
type Session struct {
	SecretHash proto.B64 `json:"secret_sha256"`
	Created    int64     `json:"created"`
	Exp        int64     `json:"exp"`
	State      State     `json:"state"`
	// Candidate is the validated phone record from pair_confirm (awaiting).
	Candidate  *store.Phone `json:"candidate,omitempty"`
	SAS        string       `json:"sas,omitempty"`
	ProposedAt int64        `json:"proposed_at,omitempty"`
}

// NewSession makes a fresh 16-byte secret for the pairing link (PROTOCOL.md
// §5) and its pending session.
func NewSession(now time.Time) ([]byte, Session) {
	return NewSessionWithSecret(now, proto.RandomSecret()[:msg.PairSecretLen])
}

// NewSessionWithSecret builds the pending session for a given secret.
func NewSessionWithSecret(now time.Time, secret []byte) ([]byte, Session) {
	h := sha256.Sum256(secret)
	return secret, Session{SecretHash: h[:], Created: now.Unix(), Exp: now.Add(TTL).Unix(), State: StatePending}
}

// WriteSession writes pairing.json atomically with mode 0600.
func WriteSession(path string, s Session) error {
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(path, raw, 0o600)
}

// ReadSession reads pairing.json (ErrNoSession if absent).
func ReadSession(path string) (Session, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return Session{}, ErrNoSession
	}
	if err != nil {
		return Session{}, err
	}
	var s Session
	if err := json.Unmarshal(raw, &s); err != nil {
		return Session{}, fmt.Errorf("pairing.json: %w", err)
	}
	return s, nil
}

// Verifier performs the session transitions; one per file, serialized within
// a process (the daemon and the CLI only touch disjoint transitions).
type Verifier struct {
	Path string
	mu   sync.Mutex
}

// Status gates decrypting a pair_confirm: nil while a session is pending and
// unexpired, or awaiting confirmation (so the same phone may retry).
func (v *Verifier) Status(now time.Time) error {
	s, err := ReadSession(v.Path)
	switch {
	case err != nil:
		return err
	case s.State == StateAwaiting:
		return nil
	case s.State != StatePending:
		return ErrUsed
	case now.Unix() > s.Exp:
		return ErrExpired
	}
	return nil
}

// Propose checks secret in constant time and moves pending -> awaiting with
// the candidate phone and SAS. A retry by the same phone while awaiting is
// accepted (fresh=false); any other phone is refused (single use).
func (v *Verifier) Propose(secret []byte, rec store.Phone, sas string, now time.Time) (fresh bool, err error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	s, err := ReadSession(v.Path)
	if err != nil {
		return false, err
	}
	h := sha256.Sum256(secret)
	if len(s.SecretHash) != sha256.Size || subtle.ConstantTimeCompare(h[:], s.SecretHash) != 1 {
		return false, ErrBadSecret
	}
	switch s.State {
	case StatePending:
	case StateAwaiting:
		if s.Candidate != nil && s.Candidate.ID == rec.ID {
			return false, nil
		}
		return false, ErrUsed
	default:
		return false, ErrUsed
	}
	if now.Unix() > s.Exp {
		return false, ErrExpired
	}
	s.State, s.Candidate, s.SAS, s.ProposedAt = StateAwaiting, &rec, sas, now.Unix()
	return true, WriteSession(v.Path, s)
}

// transition moves from -> to atomically.
func (v *Verifier) transition(from, to State) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	s, err := ReadSession(v.Path)
	if err != nil {
		return err
	}
	if s.State != from {
		return ErrNotAwaiting
	}
	s.State = to
	return WriteSession(v.Path, s)
}

// Decide records the human decision (the pair CLI): awaiting -> confirmed or
// declined.
func Decide(path string, confirmed bool) error {
	to := StateDeclined
	if confirmed {
		to = StateConfirmed
	}
	return (&Verifier{Path: path}).transition(StateAwaiting, to)
}

// WaitFor polls pairing.json until done(session) holds or ctx ends.
func WaitFor(ctx context.Context, path string, poll time.Duration, done func(Session) bool) (Session, error) {
	t := time.NewTicker(poll)
	defer t.Stop()
	for {
		s, err := ReadSession(path)
		if err != nil {
			return Session{}, err
		}
		if done(s) {
			return s, nil
		}
		select {
		case <-ctx.Done():
			return Session{}, ctx.Err()
		case <-t.C:
		}
	}
}

// Outcome is how a pairing ended.
type Outcome string

const (
	OutcomePaired   Outcome = "paired"
	OutcomeDeclined Outcome = "declined"
	OutcomeExpired  Outcome = "expired"
)

// Wait is a pending pairing's outcome, shared by everyone waiting on it.
type Wait struct {
	done    chan struct{}
	outcome Outcome
}

func (w *Wait) Done() <-chan struct{} { return w.done }

// Outcome is valid after Done is closed.
func (w *Wait) Outcome() Outcome { return w.outcome }

// Coordinator is the daemon side: it turns a verified pair_confirm into a
// session awaiting confirmation and, once the CLI decides (or the hold times
// out), stores the phone (on confirmation) and reports the outcome.
type Coordinator struct {
	Verifier  *Verifier
	Store     *store.Store
	DesktopID string
	Hold      time.Duration // default HoldTimeout
	Poll      time.Duration // default 200 ms
	Now       func() time.Time
	// OnDecided runs once per pairing after the outcome is final (the
	// daemon pushes pair_ack from here).
	OnDecided func(rec store.Phone, o Outcome)
	Log       *slog.Logger

	mu      sync.Mutex
	waiting map[string]*Wait // candidate phone id -> wait
}

// Status gates pair_confirm decryption (see Verifier.Status).
func (c *Coordinator) Status(now time.Time) error { return c.Verifier.Status(now) }

// Propose records a verified pair_confirm and returns its outcome wait.
func (c *Coordinator) Propose(secret []byte, rec store.Phone, now time.Time) (*Wait, error) {
	sas := msg.SAS(c.DesktopID, rec.ID, secret)
	if _, err := c.Verifier.Propose(secret, rec, sas, now); err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.waiting == nil {
		c.waiting = map[string]*Wait{}
	}
	if w, ok := c.waiting[rec.ID]; ok {
		return w, nil
	}
	w := &Wait{done: make(chan struct{})}
	c.waiting[rec.ID] = w
	go c.watch(rec, w)
	return w, nil
}

func (c *Coordinator) log() *slog.Logger {
	if c.Log != nil {
		return c.Log
	}
	return slog.New(slog.DiscardHandler)
}

func (c *Coordinator) watch(rec store.Phone, w *Wait) {
	hold, poll := c.Hold, c.Poll
	if hold <= 0 {
		hold = HoldTimeout
	}
	if poll <= 0 {
		poll = 200 * time.Millisecond
	}
	deadline := time.Now().Add(hold)
	o := c.awaitDecision(rec, deadline, poll)
	c.log().Info("pairing finished", "phone", rec.Name, "id", rec.ID, "outcome", o)
	c.mu.Lock()
	delete(c.waiting, rec.ID)
	w.outcome = o
	close(w.done)
	c.mu.Unlock()
	if c.OnDecided != nil {
		c.OnDecided(rec, o)
	}
}

func (c *Coordinator) awaitDecision(rec store.Phone, deadline time.Time, poll time.Duration) Outcome {
	for {
		s, err := ReadSession(c.Verifier.Path)
		switch {
		case errors.Is(err, ErrNoSession):
			return OutcomeDeclined // the pair CLI went away
		case err != nil:
			c.log().Warn("pairing session unreadable", "err", err)
		case s.State == StateConfirmed:
			if c.Now != nil {
				rec.PairedAt = c.Now().UTC()
			} else {
				rec.PairedAt = time.Now().UTC()
			}
			if err := c.Store.Put(rec); err != nil {
				c.log().Error("cannot store the confirmed phone", "err", err)
				return OutcomeExpired
			}
			return OutcomePaired
		case s.State == StateDeclined:
			return OutcomeDeclined
		case s.State == StateExpired:
			return OutcomeExpired
		}
		if time.Now().After(deadline) {
			if err := c.Verifier.transition(StateAwaiting, StateExpired); err == nil {
				return OutcomeExpired
			}
			// The CLI decided at the very last moment; read it once more.
			continue
		}
		time.Sleep(poll)
	}
}

// Payload builds the QR JSON (§5 step 1).
func Payload(id *proto.Identity, name, goos string, endpoints []string, relay string, secret []byte, exp int64) msg.PairPayload {
	if endpoints == nil {
		endpoints = []string{}
	}
	return msg.PairPayload{V: proto.Version, ID: id.ID(), Name: name, OS: goos, KEM: id.KEMPublic(), Sig: id.SigPublic(),
		Endpoints: endpoints, Relay: relay, Secret: secret, Exp: exp}
}

// RenderQR draws url as a terminal QR code.
func RenderQR(w io.Writer, url string) {
	qrterminal.GenerateWithConfig(url, qrterminal.Config{
		Level:          qrterminal.L,
		Writer:         w,
		HalfBlocks:     true,
		BlackChar:      qrterminal.BLACK_BLACK,
		WhiteBlackChar: qrterminal.WHITE_BLACK,
		WhiteChar:      qrterminal.WHITE_WHITE,
		BlackWhiteChar: qrterminal.BLACK_WHITE,
		QuietZone:      2,
	})
}

// PromptOptions configures AwaitAndConfirm.
type PromptOptions struct {
	Path      string
	Secret    []byte // the QR secret (the CLI computes the SAS itself)
	DesktopID string
	In        io.Reader
	Out       io.Writer
	AutoYes   bool          // --yes: confirm without asking (prints a warning)
	Timeout   time.Duration // answer timeout (default PromptTimeout)
	Poll      time.Duration // default 500 ms
}

// AwaitAndConfirm is the `silo-agent pair` side of §5 steps 4–5: it waits
// for the phone's pair_confirm, shows the phone's name, fingerprint and the
// SAS, asks y/N and records the decision. Only "y"/"yes" confirms; anything
// else, EOF or the timeout declines.
func AwaitAndConfirm(ctx context.Context, o PromptOptions) (store.Phone, bool, error) {
	poll := o.Poll
	if poll <= 0 {
		poll = 500 * time.Millisecond
	}
	s, err := WaitFor(ctx, o.Path, poll, func(s Session) bool {
		return s.State != StatePending || time.Now().Unix() > s.Exp
	})
	if err != nil {
		return store.Phone{}, false, err
	}
	if s.State == StatePending {
		return store.Phone{}, false, ErrExpired
	}
	if s.State != StateAwaiting || s.Candidate == nil {
		return store.Phone{}, false, ErrNotAwaiting
	}
	cand := *s.Candidate
	sas := msg.SAS(o.DesktopID, cand.ID, o.Secret)
	if subtle.ConstantTimeCompare([]byte(sas), []byte(s.SAS)) != 1 {
		_ = Decide(o.Path, false)
		return cand, false, errors.New("pairing: the code recorded by the daemon does not match; declined")
	}
	fmt.Fprintf(o.Out, "Phone %q (fingerprint %s) wants to pair. Code: %s. Does your phone show the same code? [y/N] ",
		cand.Name, msg.Fingerprint(cand.Sig), msg.FormatSAS(sas))
	yes := false
	if o.AutoYes {
		fmt.Fprintln(o.Out, "yes (--yes: confirmed without asking; make sure you started this pairing yourself)")
		yes = true
	} else {
		yes = readYes(ctx, o.In, o.Timeout)
		if !yes {
			fmt.Fprintln(o.Out)
		}
	}
	if err := Decide(o.Path, yes); err != nil {
		return cand, false, err
	}
	return cand, yes, nil
}

// readYes reads one line; true only for y/yes (case-insensitive).
func readYes(ctx context.Context, in io.Reader, timeout time.Duration) bool {
	if timeout <= 0 {
		timeout = PromptTimeout
	}
	line := make(chan string, 1)
	go func() {
		s, _ := bufio.NewReader(in).ReadString('\n')
		line <- s
	}()
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case s := <-line:
		a := strings.ToLower(strings.TrimSpace(s))
		return a == "y" || a == "yes"
	case <-t.C:
		return false
	case <-ctx.Done():
		return false
	}
}
