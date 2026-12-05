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
	forwarded bool
}

// connAgent is the per-connection agent.ExtendedAgent.
type connAgent struct {
	s    *Server
	ctx  context.Context
	proc *msg.Process

	mu    sync.Mutex
	binds []bind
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
	sc := &msg.SignContext{Desktop: a.s.Desktop, Process: a.proc, SessionBind: a.bindFor(data)}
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

// bindFor picks the session-bind matching the session id of a userauth
// request, else the most recent bind on this connection.
func (a *connAgent) bindFor(data []byte) *msg.SessionBind {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.binds) == 0 {
		return nil
	}
	pick := a.binds[len(a.binds)-1]
	if sshwire.Classify(data).Kind == sshwire.KindUserAuth && len(data) >= 4 {
		n := binary.BigEndian.Uint32(data)
		if uint64(n) <= uint64(len(data)-4) {
			sid := data[4 : 4+n]
			for _, b := range a.binds {
				if bytes.Equal(b.sessionID, sid) {
					pick = b
					break
				}
			}
		}
	}
	return &msg.SessionBind{HostKey: pick.hostKey, Forwarded: pick.forwarded}
}

func (a *connAgent) Extension(extensionType string, contents []byte) ([]byte, error) {
	if extensionType != extSessionBind {
		return nil, agent.ErrExtensionUnsupported
	}
	var req struct {
		HostKey   []byte
		SessionID []byte
		Signature []byte
		Forward   bool
	}
	if err := ssh.Unmarshal(contents, &req); err != nil {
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
	a.binds = append(a.binds, bind{hostKey: req.HostKey, sessionID: req.SessionID, forwarded: req.Forward})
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
