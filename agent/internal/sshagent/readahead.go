package sshagent

import (
	"bytes"
	"errors"
	"net"
	"sync"
)

// maxReadAhead bounds bytes buffered from a client ahead of the agent loop
// (OpenSSH caps agent messages at 256 KiB).
const maxReadAhead = 256 << 10

var errReadAheadFull = errors.New("sshagent: client sent too much data ahead of responses")

// readAhead keeps reading the connection while a request is being handled,
// so a hang-up is noticed immediately (agent.ServeAgent only reads between
// requests). Bytes read ahead (a pipelined next request) are delivered in
// order; onClose runs once when the client's side ends.
type readAhead struct {
	mu   sync.Mutex
	cond *sync.Cond
	buf  bytes.Buffer
	err  error
}

func startReadAhead(c net.Conn, onClose func(error)) *readAhead {
	r := &readAhead{}
	r.cond = sync.NewCond(&r.mu)
	go func() {
		chunk := make([]byte, 32<<10)
		for {
			n, err := c.Read(chunk)
			r.mu.Lock()
			r.buf.Write(chunk[:n])
			if err == nil && r.buf.Len() > maxReadAhead {
				err = errReadAheadFull
				_ = c.Close()
			}
			if err != nil {
				r.err = err
			}
			r.cond.Broadcast()
			r.mu.Unlock()
			if err != nil {
				onClose(err)
				return
			}
		}
	}()
	return r
}

// Read returns buffered bytes first, then the reader's terminal error.
func (r *readAhead) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for r.buf.Len() == 0 && r.err == nil {
		r.cond.Wait()
	}
	if r.buf.Len() > 0 {
		return r.buf.Read(p)
	}
	return 0, r.err
}
