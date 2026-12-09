// Package tailnet discovers this machine's Tailscale addresses, used for the
// inbox listen address and the reply endpoints advertised to phones.
package tailnet

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/leros1337/silo/agent/internal/procattr"
)

var ErrNoTailnet = errors.New("tailnet: no Tailscale address found (is Tailscale running? or set listen_addr)")

var (
	cgnat = netip.MustParsePrefix("100.64.0.0/10")
	ula   = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
)

// IsTailscale reports whether ip is in Tailscale's address ranges.
func IsTailscale(ip netip.Addr) bool {
	ip = ip.Unmap()
	return cgnat.Contains(ip) || ula.Contains(ip)
}

// Runner runs a command and returns stdout.
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

// ExecRunner runs real commands. For "tailscale" it also tries the default
// install locations when the CLI is not on PATH.
func ExecRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	candidates := []string{name}
	if name == "tailscale" {
		switch runtime.GOOS {
		case "darwin":
			candidates = append(candidates, "/Applications/Tailscale.app/Contents/MacOS/Tailscale")
		case "windows":
			candidates = append(candidates, `C:\Program Files\Tailscale\tailscale.exe`)
		}
	}
	var lastErr error
	for _, c := range candidates {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		out, err := procattr.HideConsole(exec.CommandContext(ctx, c, args...)).Output()
		cancel()
		if err == nil {
			return out, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

// InterfaceAddrs is the default address source.
func InterfaceAddrs() ([]net.Addr, error) { return net.InterfaceAddrs() }

// Info is what we learned about the local Tailscale node.
type Info struct {
	IPs     []netip.Addr // IPv4 first
	DNSName string       // MagicDNS name without trailing dot, may be empty
}

type status struct {
	BackendState string `json:"BackendState"`
	Self         *struct {
		DNSName      string   `json:"DNSName"`
		TailscaleIPs []string `json:"TailscaleIPs"`
	} `json:"Self"`
}

// Discover asks `tailscale status --json`, falling back to scanning interface
// addresses for Tailscale ranges.
func Discover(ctx context.Context, run Runner, addrs func() ([]net.Addr, error)) (Info, error) {
	if run != nil {
		if info, ok := fromCLI(ctx, run); ok {
			return info, nil
		}
	}
	if addrs != nil {
		if list, err := addrs(); err == nil {
			var info Info
			for _, a := range list {
				var ip net.IP
				switch v := a.(type) {
				case *net.IPNet:
					ip = v.IP
				case *net.IPAddr:
					ip = v.IP
				}
				if p, ok := netip.AddrFromSlice(ip); ok && IsTailscale(p.Unmap()) {
					info.IPs = append(info.IPs, p.Unmap())
				}
			}
			if len(info.IPs) > 0 {
				sortIPs(info.IPs)
				return info, nil
			}
		}
	}
	return Info{}, ErrNoTailnet
}

func fromCLI(ctx context.Context, run Runner) (Info, bool) {
	out, err := run(ctx, "tailscale", "status", "--json")
	if err != nil {
		return Info{}, false
	}
	var st status
	if err := json.Unmarshal(out, &st); err != nil || st.Self == nil {
		return Info{}, false
	}
	if st.BackendState != "" && st.BackendState != "Running" {
		return Info{}, false
	}
	info := Info{DNSName: strings.TrimSuffix(st.Self.DNSName, ".")}
	for _, s := range st.Self.TailscaleIPs {
		if ip, err := netip.ParseAddr(s); err == nil {
			info.IPs = append(info.IPs, ip.Unmap())
		}
	}
	if len(info.IPs) == 0 {
		return Info{}, false
	}
	sortIPs(info.IPs)
	return info, true
}

func sortIPs(ips []netip.Addr) {
	slices.SortStableFunc(ips, func(a, b netip.Addr) int {
		if a.Is4() == b.Is4() {
			return 0
		}
		if a.Is4() {
			return -1
		}
		return 1
	})
}

// Endpoints renders reply endpoints: IPv4 addresses, then the MagicDNS name,
// then IPv6 addresses.
func Endpoints(info Info, port int) []string {
	p := strconv.Itoa(port)
	var v4, v6 []string
	for _, ip := range info.IPs {
		if ip.Is4() {
			v4 = append(v4, "http://"+net.JoinHostPort(ip.String(), p))
		} else {
			v6 = append(v6, "http://"+net.JoinHostPort(ip.String(), p))
		}
	}
	out := v4
	if info.DNSName != "" {
		out = append(out, "http://"+net.JoinHostPort(info.DNSName, p))
	}
	return append(out, v6...)
}
