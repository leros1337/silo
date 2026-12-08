package daemon

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/leros1337/silo/agent/internal/tailnet"
)

// Inbox HTTP hardening.
const (
	inboxMaxInFlight     = 32
	inboxShutdownTimeout = 2 * time.Second
)

func newHTTPServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    8 << 10,
	}
}

type inboxServer struct {
	ip  netip.Addr // zero for static listeners
	srv *http.Server
	l   net.Listener
}

// inboxSet runs one http.Server per inbox address. In dynamic mode (Tailscale
// auto-discovery) apply() binds new addresses and closes vanished ones; in
// static mode the listeners and endpoints are fixed.
type inboxSet struct {
	handler  http.Handler
	listen   func(network, addr string) (net.Listener, error)
	port     int
	override []string // config endpoints, used while any listener is up
	log      *slog.Logger
	onChange func(endpoints []string)
	fatal    func(error) // a static listener failed

	mu        sync.Mutex
	static    bool
	servers   map[string]*inboxServer
	dnsName   string
	endpoints []string
	closed    bool
	wg        sync.WaitGroup
}

func (s *inboxSet) init() {
	if s.servers == nil {
		s.servers = map[string]*inboxServer{}
	}
	if s.endpoints == nil {
		s.endpoints = []string{}
	}
}

func (s *inboxSet) startLocked(key string, ip netip.Addr, l net.Listener) {
	e := &inboxServer{ip: ip, srv: newHTTPServer(s.handler), l: l}
	s.servers[key] = e
	static := s.static
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		err := e.srv.Serve(l)
		if err == nil || errors.Is(err, http.ErrServerClosed) {
			return
		}
		if errors.Is(err, net.ErrClosed) {
			s.mu.Lock()
			removed := s.servers[key] != e
			s.mu.Unlock()
			if removed {
				return // closed by refresh, before or while Serve started
			}
		}
		s.log.Warn("inbox listener failed", "addr", key, "err", err)
		if static {
			if s.fatal != nil {
				s.fatal(err)
			}
			return
		}
		s.mu.Lock()
		if s.servers[key] == e {
			delete(s.servers, key) // rebound on the next refresh
			s.recomputeLocked()
		}
		s.mu.Unlock()
	}()
	s.log.Info("inbox listening", "addr", key)
}

// addStatic serves fixed listeners advertising fixed endpoints.
func (s *inboxSet) addStatic(ls []net.Listener, endpoints []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	s.static = true
	for _, l := range ls {
		s.startLocked(l.Addr().String(), netip.Addr{}, l)
	}
	s.endpoints = append([]string{}, endpoints...)
}

// apply reconciles the listeners with the discovered Tailscale addresses.
// Bind failures are logged and retried on the next call.
func (s *inboxSet) apply(info tailnet.Info) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.init()
	want := map[string]netip.Addr{}
	for _, ip := range info.IPs {
		want[net.JoinHostPort(ip.String(), strconv.Itoa(s.port))] = ip
	}
	for key, e := range s.servers {
		if _, ok := want[key]; ok {
			continue
		}
		delete(s.servers, key)
		s.log.Info("inbox address gone, closing listener", "addr", key)
		// Stop accepting now, so the port is free and no new request lands
		// on the old address once Refresh returns; Shutdown below only
		// drains the connections already open.
		_ = e.l.Close()
		s.wg.Add(1)
		go func() { // let in-flight requests finish briefly
			defer s.wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), inboxShutdownTimeout)
			defer cancel()
			_ = e.srv.Shutdown(ctx)
		}()
	}
	for key, ip := range want {
		if _, ok := s.servers[key]; ok {
			continue
		}
		l, err := s.listen("tcp", key)
		if err != nil {
			s.log.Warn("inbox bind failed, will retry", "addr", key, "err", err)
			continue
		}
		s.startLocked(key, ip, l)
	}
	s.dnsName = strings.TrimSuffix(info.DNSName, ".")
	s.recomputeLocked()
}

func (s *inboxSet) recomputeLocked() {
	if s.static {
		return
	}
	var ips []netip.Addr
	for _, e := range s.servers {
		ips = append(ips, e.ip)
	}
	slices.SortFunc(ips, func(a, b netip.Addr) int {
		if a.Is4() != b.Is4() {
			if a.Is4() {
				return -1
			}
			return 1
		}
		return a.Compare(b)
	})
	eps := []string{}
	if len(ips) > 0 {
		if len(s.override) > 0 {
			eps = append(eps, s.override...)
		} else {
			eps = tailnet.Endpoints(tailnet.Info{IPs: ips, DNSName: s.dnsName}, s.port)
		}
	}
	if slices.Equal(eps, s.endpoints) {
		return
	}
	s.log.Info("reply endpoints changed", "endpoints", eps, "previous", s.endpoints)
	s.endpoints = eps
	if s.onChange != nil {
		s.onChange(append([]string{}, eps...))
	}
}

// Endpoints returns the endpoints live right now.
func (s *inboxSet) Endpoints() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string{}, s.endpoints...)
}

// Addrs lists the bound inbox addresses (requested host:port).
func (s *inboxSet) Addrs() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.servers))
	for k := range s.servers {
		out = append(out, k)
	}
	return out
}

// close shuts every server down (short grace period) and waits.
func (s *inboxSet) close() {
	s.mu.Lock()
	s.closed = true
	servers := s.servers
	s.servers = map[string]*inboxServer{}
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), inboxShutdownTimeout)
	defer cancel()
	for _, e := range servers {
		_ = e.srv.Shutdown(ctx)
		_ = e.l.Close() // never served (Serve not yet started) or already closed
	}
	s.wg.Wait()
}
