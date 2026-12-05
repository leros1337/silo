package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/leros1337/silo/proto/go/relayapi"
)

// forward sends the request verbatim (method, path, all X-Silo-* headers,
// body) to the upstream relay and copies back its status and body
// (PROTOCOL.md §6.4, push = upstream). The upstream verifies signatures
// and grants itself.
func (s *Server) forward(w http.ResponseWriter, r *http.Request, body []byte) {
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, r.Method, s.o.UpstreamURL+r.URL.Path, bytes.NewReader(body))
	if err != nil {
		s.fail(w, internalError(err))
		return
	}
	for k, vs := range r.Header {
		if strings.HasPrefix(http.CanonicalHeaderKey(k), "X-Silo-") {
			req.Header[k] = append([]string(nil), vs...)
		}
	}
	if ct := r.Header.Get("Content-Type"); ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	req.Header.Set("User-Agent", "silo-relayd/"+Version)
	resp, err := s.client.Do(req)
	if err != nil {
		s.log.Warn("upstream unreachable", "route", r.Pattern)
		writeErr(w, errf(http.StatusBadGateway, "upstream unreachable"))
		return
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, int64(s.o.Limits.MaxBody)))
	if err != nil {
		writeErr(w, errf(http.StatusBadGateway, "upstream response unreadable"))
		return
	}
	for _, h := range []string{"Content-Type", "Retry-After"} {
		if v := resp.Header.Get(h); v != "" {
			w.Header().Set(h, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(out)
}

const upstreamInfoTTL = 10 * time.Minute

// upstreamTopics returns the upstream's apns_topics, cached for 10
// minutes. On failure the last known list (possibly empty) is returned.
func (s *Server) upstreamTopics(ctx context.Context) []string {
	s.upMu.Lock()
	defer s.upMu.Unlock()
	if !s.upFetched.IsZero() && time.Since(s.upFetched) < upstreamInfoTTL {
		return s.upTopics
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.o.UpstreamURL+"/v1/info", nil)
	if err != nil {
		return s.upTopics
	}
	resp, err := s.client.Do(req)
	if err != nil {
		s.log.Warn("upstream info unavailable")
		return s.upTopics
	}
	defer resp.Body.Close()
	var info relayapi.Info
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&info) != nil {
		s.log.Warn("upstream info unusable", "status", resp.StatusCode)
		return s.upTopics
	}
	s.upTopics, s.upFetched = info.APNsTopics, time.Now()
	return s.upTopics
}
