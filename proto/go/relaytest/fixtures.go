package relaytest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"strconv"
	"strings"

	"github.com/leros1337/silo/proto/go/proto"
)

// Deterministic fixtures, so a relay that is started outside the test
// process (e.g. `wrangler dev`) can be configured before the suite runs.
// See the package documentation and cmd/relaytest-env.
const (
	// APNsKeyID / APNsTeamID go into the provider JWT; the mock APNs checks
	// them and verifies the JWT signature with APNsKeyPEM's public key.
	APNsKeyID  = "RELAYTEST1"
	APNsTeamID = "RELAYTESTT"
	// DefaultTopic is the APNs topic a direct-mode target should accept.
	// The suite registers with info.apns_topics[0], so any topic works.
	DefaultTopic = "pro.neechan.silo"
	// UnknownTopic is never accepted (422).
	UnknownTopic = "com.example.not-a-silo-topic"
	// DefaultAPNsAddr is where TestExternal's mock APNs listens.
	DefaultAPNsAddr = "127.0.0.1:8444"
	// AllowedDesktopCount is the size of the private-mode allowlist.
	AllowedDesktopCount = 64
)

func scalar(label string) []byte {
	h := sha256.Sum256([]byte("silo relaytest " + label))
	return h[:]
}

func apnsKey() *ecdsa.PrivateKey {
	k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), scalar("apns key"))
	if err != nil {
		panic(err)
	}
	return k
}

// APNsKeyPEM is the fixture APNs auth key (.p8, PKCS#8 PEM). It is a test
// key with no meaning outside this suite.
func APNsKeyPEM() []byte {
	der, err := x509.MarshalPKCS8PrivateKey(apnsKey())
	if err != nil {
		panic(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// AllowedDesktop returns the i-th deterministic desktop identity that a
// private-mode target must allowlist (0 <= i < AllowedDesktopCount).
func AllowedDesktop(i int) *proto.Identity {
	id, err := proto.IdentityFromScalars(scalar(fmt.Sprintf("desktop %d kem", i)), scalar(fmt.Sprintf("desktop %d sig", i)))
	if err != nil {
		panic(err)
	}
	return id
}

// AllowedDesktopIDs lists the ids of all AllowedDesktop identities.
func AllowedDesktopIDs() []string {
	out := make([]string, AllowedDesktopCount)
	for i := range out {
		out[i] = AllowedDesktop(i).ID()
	}
	return out
}

// ParseLimits parses "key=burst,..." (see TestExternal) into Limits.
func ParseLimits(s string) (Limits, error) {
	var l Limits
	fields := map[string]*int{
		"push_per_desktop": &l.PushPerDesktop, "stash_put_per_desktop": &l.StashPerDesktop,
		"ws_connects_per_desktop": &l.WSPerDesktop, "claims_per_phone": &l.ClaimsPerPhone,
		"status_per_device":    &l.StatusPerDevice,
		"registrations_per_ip": &l.RegistrationsPerIP, "unauthenticated_per_ip": &l.UnauthenticatedPerIP,
	}
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, v, ok := strings.Cut(part, "=")
		p := fields[strings.TrimSpace(k)]
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if !ok || p == nil || err != nil || n < 0 {
			return Limits{}, fmt.Errorf("relaytest: bad limit %q", part)
		}
		*p = n
	}
	return l, nil
}
