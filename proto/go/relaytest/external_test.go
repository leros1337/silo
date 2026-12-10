package relaytest

import (
	"os"
	"testing"

	"github.com/leros1337/silo/proto/go/relayapi"
)

// TestExternal runs the suite against a relay started outside this process:
//
//	SILO_CONFORMANCE_URL         base URL (required; the test is skipped without it)
//	SILO_CONFORMANCE_APNS_ADDR   mock APNs listen address (default 127.0.0.1:8444);
//	                             the relay's APNs URL must be http://<this address>
//	SILO_CONFORMANCE_MODE        public (default) | private
//	SILO_CONFORMANCE_PUSH        direct (default) | upstream | none
//	SILO_CONFORMANCE_LIMITS      bursts to probe, e.g. "push_per_desktop=30,stash_put_per_desktop=30"
//	                             (keys: push_per_desktop, stash_put_per_desktop,
//	                             ws_connects_per_desktop, claims_per_phone,
//	                             status_per_device,
//	                             registrations_per_ip, unauthenticated_per_ip)
//
// The relay must be configured with the fixtures from cmd/relaytest-env.
func TestExternal(t *testing.T) {
	url := os.Getenv("SILO_CONFORMANCE_URL")
	if url == "" {
		t.Skip("SILO_CONFORMANCE_URL not set")
	}
	tg := Target{
		Start:    func(testing.TB, Setup) string { return url },
		Mode:     envOr("SILO_CONFORMANCE_MODE", relayapi.ModePublic),
		Push:     envOr("SILO_CONFORMANCE_PUSH", relayapi.PushDirect),
		APNsAddr: envOr("SILO_CONFORMANCE_APNS_ADDR", DefaultAPNsAddr),
	}
	lim, err := ParseLimits(os.Getenv("SILO_CONFORMANCE_LIMITS"))
	if err != nil {
		t.Fatal(err)
	}
	tg.Limits = lim
	Run(t, tg)
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func TestParseLimits(t *testing.T) {
	l, err := ParseLimits(" push_per_desktop=30, claims_per_phone=3 ,unauthenticated_per_ip=60")
	if err != nil {
		t.Fatal(err)
	}
	if l.PushPerDesktop != 30 || l.ClaimsPerPhone != 3 || l.UnauthenticatedPerIP != 60 || l.StashPerDesktop != 0 {
		t.Fatalf("%+v", l)
	}
	for _, bad := range []string{"nope=1", "push_per_desktop", "push_per_desktop=x"} {
		if _, err := ParseLimits(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if ids := AllowedDesktopIDs(); len(ids) != AllowedDesktopCount || ids[0] == ids[1] {
		t.Fatal("allowlist fixtures")
	}
}
