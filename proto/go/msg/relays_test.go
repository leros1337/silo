package msg

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestNormalizeRelayURL(t *testing.T) {
	for in, want := range map[string]string{
		"https://Relay.Example.com/":     "https://relay.example.com",
		"HTTPS://relay.example.com:443":  "https://relay.example.com",
		"https://relay.example.com:8443": "https://relay.example.com:8443",
		"https://relay.example.com/sub/": "https://relay.example.com/sub",
		"https://h:0443":                 "https://h", // the port is a number
		"https://h:08443/":               "https://h:8443",
		"http://h:080":                   "http://h",
	} {
		if got := NormalizeRelayURL(in); got != want {
			t.Errorf("NormalizeRelayURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRelayUpdateList(t *testing.T) {
	ok := []RelayUpdate{
		{},                           // no relay at all
		{Relay: "https://a.example"}, // v1: relays absent = [relay]
		{Relay: "https://a.example", Relays: []string{"https://a.example", "https://b.example", "https://c.example"}},
		{Relay: "https://a.example", Relays: []string{"https://A.example/", "https://b.example"}}, // same after normalising
	}
	for _, u := range ok {
		if _, err := u.List(); err != nil {
			t.Errorf("%+v: %v", u, err)
		}
	}
	if l, _ := (RelayUpdate{Relay: "https://a.example"}).List(); len(l) != 1 || l[0] != "https://a.example" {
		t.Errorf("relays absent: %v", l)
	}
	if l, _ := (RelayUpdate{}).List(); len(l) != 0 {
		t.Errorf("no relay: %v", l)
	}
	bad := map[string]RelayUpdate{
		"first differs":    {Relay: "https://a.example", Relays: []string{"https://b.example", "https://a.example"}},
		"relays, no relay": {Relays: []string{"https://a.example"}},
		"too many":         {Relay: "https://a.example", Relays: []string{"https://a.example", "https://b.example", "https://c.example", "https://d.example"}},
		"duplicate":        {Relay: "https://a.example", Relays: []string{"https://a.example", "https://b.example", "https://B.example/"}},
		"http":             {Relay: "https://a.example", Relays: []string{"https://a.example", "http://b.example"}},
		"no host":          {Relay: "https://a.example", Relays: []string{"https://a.example", "https://"}},
		"bad primary":      {Relay: "ftp://a.example"},
		"empty list":       {Relay: "https://a.example", Relays: []string{}},
	}
	for name, u := range bad {
		if _, err := u.List(); err == nil {
			t.Errorf("%s: accepted %+v", name, u)
		}
	}
}

func TestRelayUpdateJSONOmitsRelaysWhenUnset(t *testing.T) {
	b, _ := json.Marshal(RelayUpdate{Relay: "https://a.example", Reply: Reply{Relay: true}})
	if strings.Contains(string(b), "relays") {
		t.Fatalf("v1 shape must not grow a relays field: %s", b)
	}
	b, _ = json.Marshal(RelayUpdate{Relay: "https://a.example", Relays: []string{"https://a.example", "https://b.example"}})
	if !strings.Contains(string(b), `"relays":["https://a.example","https://b.example"]`) {
		t.Fatalf("%s", b)
	}
	if FeatureRelays != "relays" || MaxRelays != 3 {
		t.Fatal("feature name and limit are part of the protocol (§6.8)")
	}
}

func TestNormalizeRelayURLIPv6(t *testing.T) {
	for in, want := range map[string]string{
		"https://[FD7A::1]:443/": "https://[fd7a::1]",
		"https://[fd7a::1]:8443": "https://[fd7a::1]:8443",
	} {
		if got := NormalizeRelayURL(in); got != want {
			t.Errorf("NormalizeRelayURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestValidRelayURLRejectsNonASCIIHosts(t *testing.T) {
	if ValidRelayURL("https://bücher.example") {
		t.Fatal("IDNs must be written as xn--")
	}
	if !ValidRelayURL("https://xn--bcher-kva.example") {
		t.Fatal("punycode host refused")
	}
	if _, err := (RelayUpdate{Relay: "https://a.example", Relays: []string{"https://a.example", "https://bücher.example"}}).List(); err == nil {
		t.Fatal("non-ASCII backup accepted")
	}
	if NormalizeRelayURL("https://h:0443") != NormalizeRelayURL("https://h:443") || NormalizeRelayURL("https://h:443") != NormalizeRelayURL("https://h") {
		t.Fatal(":0443, :443 and no port are the same relay")
	}
}
