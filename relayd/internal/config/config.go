// Package config loads relayd's settings: built-in defaults, then a TOML
// file, then RELAYD_* environment variables (for secrets and containers),
// then command-line flags (applied by the caller).
package config

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
)

// Duration is a time.Duration written as "1h", "30s" in TOML.
type Duration time.Duration

func (d Duration) D() time.Duration { return time.Duration(d) }

func (d *Duration) UnmarshalText(b []byte) error {
	v, err := time.ParseDuration(string(b))
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

func (d Duration) MarshalText() ([]byte, error) { return []byte(time.Duration(d).String()), nil }

// Rule is one rate limit: Rate requests per Per, bursts of up to Burst.
// Rate = 0 disables it.
type Rule struct {
	Rate  float64  `toml:"rate"`
	Per   Duration `toml:"per"`
	Burst int      `toml:"burst"`
}

// Limits are the §6.6 limits.
type Limits struct {
	PushPerDesktop     Rule `toml:"push_per_desktop"`
	PushPerPhone       Rule `toml:"push_per_phone"`
	RegistrationsPerIP Rule `toml:"registrations_per_ip"`
	WSPerDesktop       Rule `toml:"ws_connects_per_desktop"`
	StashPerDesktop    Rule `toml:"stash_put_per_desktop"`
	UnauthPerIP        Rule `toml:"unauthenticated_per_ip"`
	ClaimsPerPhone     Rule `toml:"claims_per_phone"`
	StatusPerDevice    Rule `toml:"status_per_device"`
	// MaxBody caps every request body (bytes).
	MaxBody int `toml:"max_body"`
}

type TLS struct {
	Mode     string   `toml:"mode"` // off | files | autocert
	CertFile string   `toml:"cert_file"`
	KeyFile  string   `toml:"key_file"`
	Domains  []string `toml:"domains"`
	Email    string   `toml:"email"`
	CacheDir string   `toml:"cache_dir"`
	// HTTPListen serves ACME http-01 challenges and redirects to HTTPS
	// (autocert only; empty disables, tls-alpn-01 still works on :443).
	HTTPListen string `toml:"http_listen"`
}

type APNs struct {
	KeyFile string `toml:"key_file"`
	// Key is the .p8 PEM itself, normally only from RELAYD_APNS_KEY.
	Key    string   `toml:"key"`
	KeyID  string   `toml:"key_id"`
	TeamID string   `toml:"team_id"`
	Topics []string `toml:"topics"`
	// URL overrides the Apple endpoints (tests only).
	URL string `toml:"url"`
}

type Upstream struct {
	URL string `toml:"url"`
}

type Storage struct {
	// Path is the state directory (relayd.db, autocert cache), or
	// ":memory:" for a throwaway in-memory store.
	Path string `toml:"path"`
}

// Config is the full relayd configuration.
type Config struct {
	Listen          string   `toml:"listen"`
	PublicURL       string   `toml:"public_url"`
	LogLevel        string   `toml:"log_level"`
	Mode            string   `toml:"mode"` // public | private
	AllowedDesktops []string `toml:"allowed_desktops"`
	TrustedProxies  []string `toml:"trusted_proxies"`
	Push            string   `toml:"push"` // direct | upstream | none
	TLS             TLS      `toml:"tls"`
	APNs            APNs     `toml:"apns"`
	Upstream        Upstream `toml:"upstream"`
	Storage         Storage  `toml:"storage"`
	Limits          Limits   `toml:"limits"`
}

func hourly(rate float64, burst int) Rule {
	return Rule{Rate: rate, Per: Duration(time.Hour), Burst: burst}
}

// DefaultLimits are the PROTOCOL.md §6.6 defaults.
func DefaultLimits() Limits {
	return Limits{
		PushPerDesktop:     hourly(120, 30),
		PushPerPhone:       hourly(240, 60),
		RegistrationsPerIP: hourly(20, 20),
		WSPerDesktop:       hourly(30, 10),
		StashPerDesktop:    hourly(120, 30),
		UnauthPerIP:        Rule{Rate: 60, Per: Duration(time.Minute), Burst: 60},
		ClaimsPerPhone:     hourly(3, 3),
		StatusPerDevice:    Rule{Rate: 60, Per: Duration(time.Minute), Burst: 60},
		MaxBody:            64 << 10,
	}
}

// Default is the configuration with nothing set.
func Default() Config {
	return Config{
		Listen:   ":8080",
		LogLevel: "info",
		Mode:     "public",
		Push:     "none",
		TLS:      TLS{Mode: "off"},
		Storage:  Storage{Path: "./data"},
		Limits:   DefaultLimits(),
	}
}

// Load reads path (if non-empty) over the defaults, then applies env.
func Load(path string, getenv func(string) string) (Config, error) {
	c := Default()
	if path != "" {
		md, err := toml.DecodeFile(path, &c)
		if err != nil {
			return c, fmt.Errorf("config %s: %w", path, err)
		}
		if und := md.Undecoded(); len(und) > 0 {
			keys := make([]string, len(und))
			for i, k := range und {
				keys[i] = k.String()
			}
			return c, fmt.Errorf("config %s: unknown keys: %s", path, strings.Join(keys, ", "))
		}
	}
	if getenv == nil {
		getenv = os.Getenv
	}
	c.applyEnv(getenv)
	if err := c.applyEnvLimits(getenv); err != nil {
		return c, err
	}
	return c, nil
}

// applyEnvLimits reads RELAYD_LIMIT_* in the Worker's LIMIT_* format:
// "<count>/<seconds>[/<burst>]" (burst defaults to count) or "off".
func (c *Config) applyEnvLimits(getenv func(string) string) error {
	l := &c.Limits
	for name, r := range map[string]*Rule{
		"PUSH_DESKTOP": &l.PushPerDesktop, "PUSH_PHONE": &l.PushPerPhone, "REGISTER_IP": &l.RegistrationsPerIP,
		"CLAIM_PHONE": &l.ClaimsPerPhone, "WS_DESKTOP": &l.WSPerDesktop, "STASH_DESKTOP": &l.StashPerDesktop,
		"UNAUTH_IP": &l.UnauthPerIP, "STATUS_DEVICE": &l.StatusPerDevice,
	} {
		v := strings.TrimSpace(getenv("RELAYD_LIMIT_" + name))
		if v == "" {
			continue
		}
		if v == "off" {
			*r = Rule{}
			continue
		}
		parts := strings.Split(v, "/")
		nums := make([]int, len(parts))
		ok := len(parts) == 2 || len(parts) == 3
		for i, p := range parts {
			n, err := strconv.Atoi(strings.TrimSpace(p))
			if err != nil || n <= 0 {
				ok = false
			}
			nums[i] = n
		}
		if !ok {
			return fmt.Errorf("RELAYD_LIMIT_%s=%q: want <count>/<seconds>[/<burst>] or off", name, v)
		}
		burst := nums[0]
		if len(nums) == 3 {
			burst = nums[2]
		}
		*r = Rule{Rate: float64(nums[0]), Per: Duration(time.Duration(nums[1]) * time.Second), Burst: burst}
	}
	return nil
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func (c *Config) applyEnv(getenv func(string) string) {
	str := map[string]*string{
		"RELAYD_LISTEN":        &c.Listen,
		"RELAYD_PUBLIC_URL":    &c.PublicURL,
		"RELAYD_LOG_LEVEL":     &c.LogLevel,
		"RELAYD_MODE":          &c.Mode,
		"RELAYD_PUSH":          &c.Push,
		"RELAYD_UPSTREAM_URL":  &c.Upstream.URL,
		"RELAYD_APNS_KEY":      &c.APNs.Key,
		"RELAYD_APNS_KEY_FILE": &c.APNs.KeyFile,
		"RELAYD_APNS_KEY_ID":   &c.APNs.KeyID,
		"RELAYD_APNS_TEAM_ID":  &c.APNs.TeamID,
		"RELAYD_APNS_URL":      &c.APNs.URL,
		"RELAYD_STORAGE_PATH":  &c.Storage.Path,
		"RELAYD_TLS_MODE":      &c.TLS.Mode,
	}
	for k, p := range str {
		if v := getenv(k); v != "" {
			*p = v
		}
	}
	lists := map[string]*[]string{
		"RELAYD_ALLOWED_DESKTOPS": &c.AllowedDesktops,
		"RELAYD_APNS_TOPICS":      &c.APNs.Topics,
		"RELAYD_TRUSTED_PROXIES":  &c.TrustedProxies,
		"RELAYD_TLS_DOMAINS":      &c.TLS.Domains,
	}
	for k, p := range lists {
		if v := getenv(k); v != "" {
			*p = splitList(v)
		}
	}
}

var deviceID = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)

// IsDeviceID reports whether s looks like a Silo device id.
func IsDeviceID(s string) bool { return deviceID.MatchString(s) }

func httpURL(s string) error {
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return fmt.Errorf("%q is not an http(s) URL", s)
	}
	return nil
}

// Validate checks the configuration for consistency.
func (c *Config) Validate() error {
	var errs []error
	bad := func(f string, a ...any) { errs = append(errs, fmt.Errorf(f, a...)) }
	if c.Listen == "" {
		bad("listen is empty")
	}
	if c.PublicURL != "" {
		if err := httpURL(c.PublicURL); err != nil {
			bad("public_url: %v", err)
		}
	}
	switch c.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		bad("log_level %q: want debug, info, warn or error", c.LogLevel)
	}
	switch c.Mode {
	case "public":
	case "private":
		if len(c.AllowedDesktops) == 0 {
			bad("mode = private needs allowed_desktops")
		}
	default:
		bad("mode %q: want public or private", c.Mode)
	}
	for _, d := range c.AllowedDesktops {
		if !IsDeviceID(d) {
			bad("allowed_desktops: %q is not a device id", d)
		}
	}
	if _, err := c.ProxyNets(); err != nil {
		bad("trusted_proxies: %v", err)
	}
	switch c.Push {
	case "none":
	case "direct":
		if c.APNs.Key == "" && c.APNs.KeyFile == "" {
			bad("push = direct needs apns.key_file (or RELAYD_APNS_KEY)")
		}
		if c.APNs.KeyID == "" || c.APNs.TeamID == "" {
			bad("push = direct needs apns.key_id and apns.team_id")
		}
		if len(c.APNs.Topics) == 0 {
			bad("push = direct needs apns.topics")
		}
		if c.APNs.URL != "" {
			if err := httpURL(c.APNs.URL); err != nil {
				bad("apns.url: %v", err)
			}
		}
	case "upstream":
		if c.Upstream.URL == "" {
			bad("push = upstream needs upstream.url")
		} else if err := httpURL(c.Upstream.URL); err != nil {
			bad("upstream.url: %v", err)
		}
	default:
		bad("push %q: want direct, upstream or none", c.Push)
	}
	switch c.TLS.Mode {
	case "off":
	case "files":
		if c.TLS.CertFile == "" || c.TLS.KeyFile == "" {
			bad("tls.mode = files needs tls.cert_file and tls.key_file")
		}
	case "autocert":
		if len(c.TLS.Domains) == 0 {
			bad("tls.mode = autocert needs tls.domains")
		}
	default:
		bad("tls.mode %q: want off, files or autocert", c.TLS.Mode)
	}
	if c.Storage.Path == "" {
		bad("storage.path is empty")
	}
	l := c.Limits
	for name, r := range map[string]Rule{
		"push_per_desktop": l.PushPerDesktop, "push_per_phone": l.PushPerPhone,
		"registrations_per_ip": l.RegistrationsPerIP, "ws_connects_per_desktop": l.WSPerDesktop,
		"stash_put_per_desktop": l.StashPerDesktop, "unauthenticated_per_ip": l.UnauthPerIP,
		"claims_per_phone": l.ClaimsPerPhone, "status_per_device": l.StatusPerDevice,
	} {
		if r.Rate < 0 || r.Burst < 0 || r.Per < 0 || (r.Rate > 0 && (r.Per == 0 || r.Burst == 0)) {
			bad("limits.%s: rate, per and burst must be positive (rate = 0 disables)", name)
		}
	}
	if l.MaxBody < 8<<10 {
		bad("limits.max_body must be at least 8192")
	}
	return errors.Join(errs...)
}

// ProxyNets parses trusted_proxies (CIDRs or single addresses).
func (c *Config) ProxyNets() ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range c.TrustedProxies {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("%q is not a CIDR or address", s)
		}
		out = append(out, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
	}
	return out, nil
}

// APNsKeyPEM returns the inline key, or reads key_file.
func (c *Config) APNsKeyPEM() ([]byte, error) {
	if c.APNs.Key != "" {
		return []byte(c.APNs.Key), nil
	}
	if c.APNs.KeyFile == "" {
		return nil, errors.New("no APNs key configured")
	}
	return os.ReadFile(c.APNs.KeyFile)
}

// Redacted renders the effective configuration as TOML with secrets
// replaced.
func (c Config) Redacted() string {
	if c.APNs.Key != "" {
		c.APNs.Key = fmt.Sprintf("[redacted, %d bytes]", len(c.APNs.Key))
	}
	var buf bytes.Buffer
	if err := toml.NewEncoder(&buf).Encode(c); err != nil {
		return "unprintable config: " + err.Error()
	}
	return buf.String()
}
