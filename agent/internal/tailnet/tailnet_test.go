package tailnet

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"testing"
)

const statusJSON = `{
  "BackendState": "Running",
  "Self": {
    "DNSName": "mac-studio.tail1234.ts.net.",
    "TailscaleIPs": ["100.101.102.103", "fd7a:115c:a1e0::1"]
  }
}`

func runner(out string, err error) Runner {
	return func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name != "tailscale" || !reflect.DeepEqual(args, []string{"status", "--json"}) {
			return nil, errors.New("unexpected command")
		}
		return []byte(out), err
	}
}

func noAddrs() ([]net.Addr, error) { return nil, nil }

func TestDiscoverFromCLI(t *testing.T) {
	info, err := Discover(context.Background(), runner(statusJSON, nil), noAddrs)
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.Addr{netip.MustParseAddr("100.101.102.103"), netip.MustParseAddr("fd7a:115c:a1e0::1")}
	if !reflect.DeepEqual(info.IPs, want) || info.DNSName != "mac-studio.tail1234.ts.net" {
		t.Fatalf("info %+v", info)
	}
	eps := Endpoints(info, 7465)
	wantEps := []string{"http://100.101.102.103:7465", "http://mac-studio.tail1234.ts.net:7465", "http://[fd7a:115c:a1e0::1]:7465"}
	if !reflect.DeepEqual(eps, wantEps) {
		t.Fatalf("endpoints %v", eps)
	}
}

func TestDiscoverFallsBackToInterfaces(t *testing.T) {
	addrs := func() ([]net.Addr, error) {
		return []net.Addr{
			&net.IPNet{IP: net.ParseIP("192.168.1.5"), Mask: net.CIDRMask(24, 32)},
			&net.IPNet{IP: net.ParseIP("100.70.1.2"), Mask: net.CIDRMask(32, 32)},
			&net.IPNet{IP: net.ParseIP("100.200.1.2"), Mask: net.CIDRMask(32, 32)}, // outside 100.64/10
		}, nil
	}
	for name, run := range map[string]Runner{
		"cli missing": runner("", errors.New("not found")),
		"stopped":     runner(`{"BackendState":"Stopped","Self":{"TailscaleIPs":["100.1.1.1"]}}`, nil),
		"garbage":     runner("not json", nil),
	} {
		info, err := Discover(context.Background(), run, addrs)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(info.IPs) != 1 || info.IPs[0].String() != "100.70.1.2" || info.DNSName != "" {
			t.Fatalf("%s: %+v", name, info)
		}
	}
}

func TestDiscoverNothing(t *testing.T) {
	if _, err := Discover(context.Background(), runner("", errors.New("x")), noAddrs); !errors.Is(err, ErrNoTailnet) {
		t.Fatalf("err %v", err)
	}
}

func TestIsTailscale(t *testing.T) {
	for s, want := range map[string]bool{
		"100.64.0.1": true, "100.127.255.255": true, "100.128.0.1": false, "10.0.0.1": false,
		"fd7a:115c:a1e0:ab12::1": true, "fd7a:115c:a1e1::1": false,
	} {
		if IsTailscale(netip.MustParseAddr(s)) != want {
			t.Fatalf("%s", s)
		}
	}
}
