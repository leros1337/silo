package msg

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// FeatureRelays is the phone feature flag for backup relays (§6.8).
const FeatureRelays = "relays"

// MaxRelays is how many relays a desktop may use: a primary and two backups (§6.8).
const MaxRelays = 3

// NormalizeRelayURL is the form relay URLs are compared in (§6.8): lower-case
// scheme and host, the port as a number without the default port, no
// trailing slash. Unparseable input is returned trimmed.
func NormalizeRelayURL(s string) string {
	s = strings.TrimSpace(s)
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return strings.TrimRight(s, "/")
	}
	u.Scheme = strings.ToLower(u.Scheme)
	host, port := strings.ToLower(u.Hostname()), u.Port()
	if n, err := strconv.ParseUint(port, 10, 16); err == nil {
		port = strconv.FormatUint(n, 10) // ":0443" is ":443"
	}
	if (u.Scheme == "https" && port == "443") || (u.Scheme == "http" && port == "80") {
		port = ""
	}
	switch {
	case port != "":
		u.Host = net.JoinHostPort(host, port)
	case strings.Contains(host, ":"): // IPv6 literal
		u.Host = "[" + host + "]"
	default:
		u.Host = host
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawPath = ""
	return u.String()
}

// ValidRelayURL reports whether s is a relay URL a phone accepts: https with
// an ASCII host (§6.8: internationalised names in their xn-- form).
func ValidRelayURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && ASCIIHost(u.Hostname())
}

// ASCIIHost reports whether a URL host is plain ASCII (§6.8).
func ASCIIHost(h string) bool {
	for i := 0; i < len(h); i++ {
		if h[i] >= 0x80 {
			return false
		}
	}
	return true
}

// List returns the relays a relay_update names, primary first, checked as a
// phone checks them (§6.8): relays[0] == relay, at most MaxRelays, https with
// a host, no duplicates after NormalizeRelayURL.
func (u RelayUpdate) List() ([]string, error) {
	if u.Relays == nil {
		if u.Relay == "" {
			return nil, nil
		}
		if !ValidRelayURL(u.Relay) {
			return nil, fmt.Errorf("relay %q: not an https URL with a host", u.Relay)
		}
		return []string{u.Relay}, nil
	}
	if u.Relay == "" {
		return nil, errors.New("relays without relay")
	}
	if len(u.Relays) == 0 || len(u.Relays) > MaxRelays {
		return nil, fmt.Errorf("relays: %d entries, want 1 to %d", len(u.Relays), MaxRelays)
	}
	if NormalizeRelayURL(u.Relays[0]) != NormalizeRelayURL(u.Relay) {
		return nil, errors.New("relays[0] is not relay")
	}
	seen := map[string]bool{}
	for _, r := range u.Relays {
		if !ValidRelayURL(r) {
			return nil, fmt.Errorf("relay %q: not an https URL with a host", r)
		}
		n := NormalizeRelayURL(r)
		if seen[n] {
			return nil, fmt.Errorf("relay %q listed twice", r)
		}
		seen[n] = true
	}
	return append([]string(nil), u.Relays...), nil
}
