// Package sshagent serves the OpenSSH agent protocol locally, listing the keys
// of paired phones and forwarding sign requests to the broker.
package sshagent

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/leros1337/silo/agent/internal/broker"
	"github.com/leros1337/silo/agent/internal/peer"
	"github.com/leros1337/silo/agent/internal/store"
	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/sshwire"
)

// ErrNotSupported is returned for key management operations: keys live on the phone.
var ErrNotSupported = errors.New("silo: operation not supported (keys live on the phone)")

const (
	// ExtRunAction asks the agent to run a named action (`silo-agent action
	// run`, PROTOCOL.md §4.1.1). Request: string name. Reply: SSH_AGENT_SUCCESS
	// followed by the JSON result.
	ExtRunAction   = "silo-run@neechan.pro"
	agentSuccess   = 6
	extSessionBind = "session-bind@openssh.com"
	maxBinds       = 16 // same limit as OpenSSH's ssh-agent
)

// Keys lists paired phones and their keys.
type Keys interface {
	Phones() []store.Phone
}

// Signer forwards a signature request (the broker).
type Signer interface {
	Sign(ctx context.Context, keyBlob, data []byte, flags uint32, sc *msg.SignContext) ([]byte, error)
}

// Server is the agent.
type Server struct {
	Keys    Keys
	Signer  Signer
	Desktop string
	Log     *slog.Logger
	// PeerInfo identifies the client process (default peer.FromConn).
	PeerInfo func(net.Conn) *msg.Process
	// RunAction runs a named action for ExtRunAction and returns its JSON
	// result; nil disables the extension (as on an action's own socket).
	RunAction func(ctx context.Context, name string, caller *msg.Process) []byte
}

func (s *Server) log() *slog.Logger {
	if s.Log != nil {
		return s.Log
	}
	return slog.New(slog.DiscardHandler)
}

// Serve accepts connections until ctx ends (it closes l) or Accept fails.
func (s *Server) Serve(ctx context.Context, l net.Listener) error {
	stop := context.AfterFunc(ctx, func() { _ = l.Close() })
	defer stop()
	for {
		c, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			return err
		}
		go s.ServeConn(ctx, c)
	}
}

// ServeConn serves one client connection until it closes or ctx ends.
func (s *Server) ServeConn(ctx context.Context, c net.Conn) {
	defer c.Close()
	info := s.PeerInfo
	if info == nil {
		info = peer.FromConn
	}
	proc := info(c) // from the raw conn, before wrapping

	// The per-connection context is cancelled as soon as the client hangs
	// up, even while a sign request is waiting for the phone, so the broker
	// drops the pending entry at once.
	connCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	ra := startReadAhead(c, func(error) { cancel(broker.ErrClientDisconnected) })

	ca := &connAgent{s: s, ctx: connCtx, proc: proc}
	rw := struct {
		io.Reader
		io.Writer
	}{ra, c}
	if err := agent.ServeAgent(ca, rw); !errors.Is(err, io.EOF) && ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
		s.log().Debug("agent connection ended", "err", err)
	}
}

type bind struct {
	hostKey   []byte
	sessionID []byte
	signature []byte
}

// connAgent is the per-connection agent.ExtendedAgent.
type connAgent struct {
	s    *Server
	ctx  context.Context
	proc *msg.Process

	mu    sync.Mutex
	binds []bind
	// forwarded: a client asked to bind this connection for agent forwarding,
	// so everything after that may come from the remote host. Sticky, and set
	// even when the bind itself is refused.
	forwarded bool
	// bindTried: some session-bind was attempted, valid or not.
	bindTried bool
}

var _ agent.ExtendedAgent = (*connAgent)(nil)

func (a *connAgent) List() ([]*agent.Key, error) {
	var out []*agent.Key
	for _, p := range a.s.Keys.Phones() {
		for _, k := range p.Keys {
			alg, err := sshwire.ValidateKeyBlob(k.Blob)
			if err != nil {
				continue
			}
			out = append(out, &agent.Key{Format: alg, Blob: k.Blob,
				Comment: keyComment(k, p.Name)})
		}
	}
	return out, nil
}

func (a *connAgent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return a.SignWithFlags(key, data, 0)
}

func (a *connAgent) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	sb, local := a.origin(data)
	sc := &msg.SignContext{Desktop: a.s.Desktop, Process: a.proc, SessionBind: sb, Local: local}
	blob, err := a.s.Signer.Sign(a.ctx, key.Marshal(), data, uint32(flags), sc)
	if err != nil {
		return nil, err
	}
	sig := new(ssh.Signature)
	if err := ssh.Unmarshal(blob, sig); err != nil {
		return nil, fmt.Errorf("silo: bad signature blob: %w", err)
	}
	return sig, nil
}

// origin describes where a request comes from: the session-bind matching the
// session id of a userauth request (else the most recent bind on this
// connection), and whether the request is known to be local (§4.1.2).
func (a *connAgent) origin(data []byte) (*msg.SessionBind, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	login := sshwire.Classify(data).Kind == sshwire.KindUserAuth
	if len(a.binds) == 0 {
		if a.forwarded {
			return &msg.SessionBind{Forwarded: true}, false
		}
		// ssh itself only signs logins. Anything else arriving from an ssh
		// process is a forwarded agent of a client too old to bind (< 8.9).
		return nil, !a.bindTried && a.proc != nil && a.proc.Name != "" && (login || !isSSHClient(a.proc.Name))
	}
	pick, matched := a.binds[len(a.binds)-1], false
	if login && len(data) >= 4 {
		n := binary.BigEndian.Uint32(data)
		if uint64(n) <= uint64(len(data)-4) {
			sid := data[4 : 4+n]
			for _, b := range a.binds {
				if bytes.Equal(b.sessionID, sid) {
					pick, matched = b, true
					break
				}
			}
		}
	}
	sb := &msg.SessionBind{HostKey: pick.hostKey, Forwarded: a.forwarded}
	if matched {
		sb.Signature = pick.signature
	}
	return sb, matched && !a.forwarded
}

// isSSHClient reports whether name is the OpenSSH client.
func isSSHClient(name string) bool {
	name = strings.ToLower(name)
	return name == "ssh" || name == "ssh.exe"
}

func (a *connAgent) Extension(extensionType string, contents []byte) ([]byte, error) {
	if extensionType == ExtRunAction && a.s.RunAction != nil {
		var req struct{ Name string }
		if err := ssh.Unmarshal(contents, &req); err != nil {
			return nil, fmt.Errorf("silo: run action: %w", err)
		}
		return append([]byte{agentSuccess}, a.s.RunAction(a.ctx, req.Name, a.proc)...), nil
	}
	if extensionType != extSessionBind {
		return nil, agent.ErrExtensionUnsupported
	}
	var req struct {
		HostKey   []byte
		SessionID []byte
		Signature []byte
		Forward   bool
	}
	err := ssh.Unmarshal(contents, &req)
	// Before any check: ssh carries on when a bind is refused, so a refused
	// forwarding bind (say, an unknown host key type) must still count.
	a.mu.Lock()
	a.bindTried = true
	if err != nil || req.Forward {
		a.forwarded = true
	}
	a.mu.Unlock()
	if err != nil {
		return nil, fmt.Errorf("silo: session-bind: %w", err)
	}
	hk, err := ssh.ParsePublicKey(req.HostKey)
	if err != nil {
		return nil, fmt.Errorf("silo: session-bind host key: %w", err)
	}
	sig := new(ssh.Signature)
	if err := ssh.Unmarshal(req.Signature, sig); err != nil {
		return nil, fmt.Errorf("silo: session-bind signature: %w", err)
	}
	if err := hk.Verify(req.SessionID, sig); err != nil {
		return nil, fmt.Errorf("silo: session-bind signature does not verify: %w", err)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.binds) >= maxBinds {
		return nil, errors.New("silo: too many session binds")
	}
	a.binds = append(a.binds, bind{hostKey: req.HostKey, sessionID: req.SessionID, signature: req.Signature})
	a.s.log().Debug("session bound", "host_key", ssh.FingerprintSHA256(hk), "forwarded", req.Forward)
	return nil, nil
}

func (a *connAgent) Add(agent.AddedKey) error       { return ErrNotSupported }
func (a *connAgent) Remove(ssh.PublicKey) error     { return ErrNotSupported }
func (a *connAgent) RemoveAll() error               { return ErrNotSupported }
func (a *connAgent) Lock([]byte) error              { return ErrNotSupported }
func (a *connAgent) Unlock([]byte) error            { return ErrNotSupported }
func (a *connAgent) Signers() ([]ssh.Signer, error) { return nil, ErrNotSupported }

// keyComment is the comment ssh-add -l shows for a key.
func keyComment(k store.Key, phone string) string {
	if k.Software() {
		return fmt.Sprintf("%s (silo: %s, software key)", k.Name, phone)
	}
	return fmt.Sprintf("%s (silo: %s)", k.Name, phone)
}

// RunAction asks the agent on c to run the named action and returns its JSON
// result. It blocks until the action has finished.
func RunAction(c net.Conn, name string) ([]byte, error) {
	res, err := agent.NewClient(c).Extension(ExtRunAction, ssh.Marshal(struct{ Name string }{name}))
	if err != nil {
		if errors.Is(err, agent.ErrExtensionUnsupported) {
			return nil, errors.New("silo: the running agent does not support actions (restart it after updating)")
		}
		return nil, err
	}
	if len(res) == 0 || res[0] != agentSuccess {
		return nil, errors.New("silo: unexpected reply to the action request")
	}
	return res[1:], nil
}
