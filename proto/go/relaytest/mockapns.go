package relaytest

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"time"

	"github.com/leros1337/silo/proto/go/proto"
)

// APNsRequest is one request the mock APNs received.
type APNsRequest struct {
	Token   string
	Proto   int // HTTP major version
	Header  http.Header
	Payload []byte
	// APNsID is the apns-id header the mock answered with.
	APNsID string
	// JWTError is empty when the provider JWT is a valid ES256 token for
	// APNsKeyID / APNsTeamID signed with APNsKeyPEM.
	JWTError string
}

type mockResponse struct {
	status int
	reason string
}

// MockAPNs imitates api.push.apple.com: POST /3/device/{token}. Every
// request is recorded; the answer is 200 with a fresh apns-id unless
// Respond programmed something else for that token.
type MockAPNs struct {
	srv  *httptest.Server
	now  func() time.Time
	pub  *ecdsa.PublicKey
	mu   sync.Mutex
	reqs []APNsRequest
	resp map[string]mockResponse
}

// NewMockAPNs listens on addr ("127.0.0.1:0" for any port). With useTLS it
// serves TLS with HTTP/2 like the real service; the relay must then trust
// RootCAs().
func NewMockAPNs(addr string, useTLS bool, now func() time.Time) (*MockAPNs, error) {
	if now == nil {
		now = time.Now
	}
	m := &MockAPNs{now: now, pub: &apnsKey().PublicKey, resp: map[string]mockResponse{}}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(m.serve))
	if addr != "" {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return nil, fmt.Errorf("mock APNs listen %s: %w", addr, err)
		}
		_ = srv.Listener.Close()
		srv.Listener = ln
	}
	if useTLS {
		srv.EnableHTTP2 = true
		srv.StartTLS()
	} else {
		srv.Start()
	}
	m.srv = srv
	return m, nil
}

// URL is the base URL the relay must send to: URL() + "/3/device/" + token.
func (m *MockAPNs) URL() string { return m.srv.URL }

// RootCAs trusts the mock's certificate (nil without TLS).
func (m *MockAPNs) RootCAs() *x509.CertPool {
	if m.srv.TLS == nil {
		return nil
	}
	pool := x509.NewCertPool()
	pool.AddCert(m.srv.Certificate())
	return pool
}

func (m *MockAPNs) Close() { m.srv.Close() }

// Respond makes future requests for token answer status with reason.
func (m *MockAPNs) Respond(token string, status int, reason string) {
	m.mu.Lock()
	m.resp[token] = mockResponse{status, reason}
	m.mu.Unlock()
}

// Requests returns what was received for token (all tokens if "").
func (m *MockAPNs) Requests(token string) []APNsRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []APNsRequest
	for _, r := range m.reqs {
		if token == "" || r.Token == token {
			out = append(out, r)
		}
	}
	return out
}

func (m *MockAPNs) serve(w http.ResponseWriter, r *http.Request) {
	token, ok := strings.CutPrefix(r.URL.Path, "/3/device/")
	if r.Method != http.MethodPost || !ok || token == "" {
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"reason":"BadPath"}`)
		return
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	id := apnsID()
	req := APNsRequest{Token: token, Proto: r.ProtoMajor, Header: r.Header.Clone(), Payload: body, APNsID: id,
		JWTError: m.checkJWT(r.Header.Get("authorization"))}
	m.mu.Lock()
	m.reqs = append(m.reqs, req)
	resp, programmed := m.resp[token]
	m.mu.Unlock()
	w.Header().Set("apns-id", id)
	if !programmed || resp.status == http.StatusOK {
		w.WriteHeader(http.StatusOK)
		return
	}
	w.Header().Set("content-type", "application/json")
	w.WriteHeader(resp.status)
	_ = json.NewEncoder(w).Encode(map[string]any{"reason": resp.reason, "timestamp": m.now().UnixMilli()})
}

func apnsID() string {
	b, _ := proto.DecodeB64(proto.RandomID())
	return fmt.Sprintf("%X-%X-%X-%X-%X", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func (m *MockAPNs) checkJWT(auth string) string {
	tok, ok := strings.CutPrefix(auth, "bearer ")
	if !ok {
		return "authorization is not \"bearer <jwt>\""
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return "jwt does not have three parts"
	}
	var hdr struct{ Alg, Kid string }
	var claims struct {
		Iss string
		Iat int64
	}
	if raw, err := base64.RawURLEncoding.DecodeString(parts[0]); err != nil || json.Unmarshal(raw, &hdr) != nil {
		return "jwt header is not b64u JSON"
	}
	if raw, err := base64.RawURLEncoding.DecodeString(parts[1]); err != nil || json.Unmarshal(raw, &claims) != nil {
		return "jwt claims are not b64u JSON"
	}
	if hdr.Alg != "ES256" || hdr.Kid != APNsKeyID {
		return fmt.Sprintf("jwt header alg=%q kid=%q, want ES256 / %s", hdr.Alg, hdr.Kid, APNsKeyID)
	}
	if claims.Iss != APNsTeamID {
		return fmt.Sprintf("jwt iss=%q, want %s", claims.Iss, APNsTeamID)
	}
	if d := m.now().Sub(time.Unix(claims.Iat, 0)); d < -5*time.Minute || d > time.Hour {
		return fmt.Sprintf("jwt iat is %v away from now", d)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		return "jwt signature is not 64 raw bytes"
	}
	h := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(m.pub, h[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return "jwt signature does not verify with the fixture APNs key"
	}
	return ""
}
