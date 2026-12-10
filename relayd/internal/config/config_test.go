package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const desktopA = "AAAAAAAAAAAAAAAAAAAAAA"

func write(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "relayd.toml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func noEnv(string) string { return "" }

func TestDefaults(t *testing.T) {
	c := Default()
	if c.Listen != ":8080" || c.Mode != "public" || c.Push != "none" || c.TLS.Mode != "off" || c.LogLevel != "info" {
		t.Fatalf("defaults %+v", c)
	}
	l := c.Limits
	if l.PushPerDesktop.Rate != 120 || l.PushPerDesktop.Per.D() != time.Hour || l.PushPerDesktop.Burst != 30 {
		t.Fatalf("push/desktop default %+v", l.PushPerDesktop)
	}
	if l.UnauthPerIP.Rate != 60 || l.UnauthPerIP.Per.D() != time.Minute {
		t.Fatalf("unauth default %+v", l.UnauthPerIP)
	}
	if l.RegistrationsPerIP.Rate != 20 || l.WSPerDesktop.Rate != 30 || l.StashPerDesktop.Rate != 120 || l.PushPerPhone.Rate != 240 {
		t.Fatalf("limits %+v", l)
	}
	if r := l.ClaimsPerPhone; r.Rate != 3 || r.Per.D() != time.Hour || r.Burst != 3 {
		t.Fatalf("claims default %+v", r)
	}
	if r := l.StatusPerDevice; r.Rate != 60 || r.Per.D() != time.Minute || r.Burst != 60 {
		t.Fatalf("status default %+v", r)
	}
	if c.Limits.MaxBody != 64<<10 {
		t.Fatalf("max body %d", c.Limits.MaxBody)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("defaults invalid: %v", err)
	}
}

func TestLoadFileAndEnvOverrides(t *testing.T) {
	p := write(t, `
listen = "127.0.0.1:9000"
public_url = "https://relay.example.com"
mode = "private"
allowed_desktops = ["`+desktopA+`"]
trusted_proxies = ["10.0.0.0/8", "127.0.0.1"]
push = "direct"
log_level = "debug"

[apns]
key_file = "/etc/relayd/AuthKey.p8"
key_id = "FROMFILE"
team_id = "TEAM"
topics = ["com.example.silo"]

[storage]
path = "/var/lib/relayd"

[limits.push_per_desktop]
rate = 10
per = "1m"
burst = 3
`)
	env := map[string]string{
		"RELAYD_APNS_KEY_ID": "FROMENV",
		"RELAYD_APNS_KEY":    "-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----", // gitleaks:allow (placeholder, not a key)
	}
	c, err := Load(p, func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != "127.0.0.1:9000" || c.Mode != "private" || c.Push != "direct" || c.LogLevel != "debug" {
		t.Fatalf("loaded %+v", c)
	}
	if c.APNs.KeyID != "FROMENV" || c.APNs.TeamID != "TEAM" || c.APNs.Key == "" {
		t.Fatalf("env override: %+v", c.APNs)
	}
	if r := c.Limits.PushPerDesktop; r.Rate != 10 || r.Per.D() != time.Minute || r.Burst != 3 {
		t.Fatalf("limit %+v", r)
	}
	// Untouched limits keep their defaults.
	if c.Limits.UnauthPerIP.Rate != 60 {
		t.Fatal("unset limit lost its default")
	}
}

func TestUnknownKeyRejected(t *testing.T) {
	p := write(t, "listn = \":1\"\n")
	if _, err := Load(p, noEnv); err == nil || !strings.Contains(err.Error(), "listn") {
		t.Fatalf("err = %v", err)
	}
}

func TestEnvAllowedDesktopsAndTopics(t *testing.T) {
	env := map[string]string{
		"RELAYD_MODE":             "private",
		"RELAYD_ALLOWED_DESKTOPS": desktopA + ", BBBBBBBBBBBBBBBBBBBBBB",
		"RELAYD_PUSH":             "upstream",
		"RELAYD_UPSTREAM_URL":     "https://silo-relay.neechan.pro",
	}
	c, err := Load("", func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	if len(c.AllowedDesktops) != 2 || c.AllowedDesktops[1] != "BBBBBBBBBBBBBBBBBBBBBB" {
		t.Fatalf("allowed %v", c.AllowedDesktops)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestValidate(t *testing.T) {
	cases := map[string]func(c *Config){
		"bad mode":             func(c *Config) { c.Mode = "secret" },
		"private without list": func(c *Config) { c.Mode = "private" },
		"bad desktop id":       func(c *Config) { c.AllowedDesktops = []string{"short"} },
		"bad push":             func(c *Config) { c.Push = "carrier-pigeon" },
		"direct without key": func(c *Config) {
			c.Push = "direct"
			c.APNs.KeyID, c.APNs.TeamID, c.APNs.Topics = "k", "t", []string{"x"}
		},
		"direct without topics":   func(c *Config) { c.Push = "direct"; c.APNs.Key, c.APNs.KeyID, c.APNs.TeamID = "pem", "k", "t" },
		"upstream without url":    func(c *Config) { c.Push = "upstream" },
		"upstream bad url":        func(c *Config) { c.Push = "upstream"; c.Upstream.URL = "ftp://x" },
		"tls files without cert":  func(c *Config) { c.TLS.Mode = "files" },
		"autocert without domain": func(c *Config) { c.TLS.Mode = "autocert" },
		"bad tls mode":            func(c *Config) { c.TLS.Mode = "maybe" },
		"bad proxy":               func(c *Config) { c.TrustedProxies = []string{"not-a-cidr"} },
		"bad log level":           func(c *Config) { c.LogLevel = "loud" },
		"empty listen":            func(c *Config) { c.Listen = "" },
		"negative burst":          func(c *Config) { c.Limits.PushPerPhone.Burst = -1 },
		"tiny max body":           func(c *Config) { c.Limits.MaxBody = 100 },
	}
	for name, mut := range cases {
		c := Default()
		mut(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestTrustedProxyParsing(t *testing.T) {
	c := Default()
	c.TrustedProxies = []string{"10.0.0.0/8", "192.168.1.1", "::1"}
	nets, err := c.ProxyNets()
	if err != nil {
		t.Fatal(err)
	}
	if len(nets) != 3 || nets[1].String() != "192.168.1.1/32" || nets[2].String() != "::1/128" {
		t.Fatalf("nets %v", nets)
	}
}

func TestRedactedHidesSecrets(t *testing.T) {
	c := Default()
	c.APNs.Key = "-----BEGIN PRIVATE KEY-----\nSECRETSECRET\n-----END PRIVATE KEY-----"
	c.APNs.KeyFile = "/etc/relayd/key.p8"
	out := c.Redacted()
	if strings.Contains(out, "SECRETSECRET") {
		t.Fatal("key leaked")
	}
	if !strings.Contains(out, "redacted") || !strings.Contains(out, "/etc/relayd/key.p8") {
		t.Fatalf("redacted output:\n%s", out)
	}
}

func TestLoadKeyPEM(t *testing.T) {
	dir := t.TempDir()
	kf := filepath.Join(dir, "k.p8")
	_ = os.WriteFile(kf, []byte("PEMDATA"), 0o600)
	c := Default()
	c.APNs.KeyFile = kf
	b, err := c.APNsKeyPEM()
	if err != nil || string(b) != "PEMDATA" {
		t.Fatalf("%q %v", b, err)
	}
	c.APNs.Key = "INLINE"
	if b, _ := c.APNsKeyPEM(); string(b) != "INLINE" {
		t.Fatal("inline key should win")
	}
}

func TestEnvLimitOverrides(t *testing.T) {
	env := map[string]string{
		"RELAYD_LIMIT_UNAUTH_IP":     "off",
		"RELAYD_LIMIT_PUSH_DESKTOP":  "10/60/3",
		"RELAYD_LIMIT_CLAIM_PHONE":   "5/3600",
		"RELAYD_LIMIT_STATUS_DEVICE": "10/60",
	}
	c, err := Load("", func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	if c.Limits.UnauthPerIP.Rate != 0 {
		t.Fatalf("off: %+v", c.Limits.UnauthPerIP)
	}
	if r := c.Limits.PushPerDesktop; r.Rate != 10 || r.Per.D() != time.Minute || r.Burst != 3 {
		t.Fatalf("push: %+v", r)
	}
	if r := c.Limits.StatusPerDevice; r.Rate != 10 || r.Per.D() != time.Minute || r.Burst != 10 {
		t.Fatalf("status: %+v", r)
	}
	if r := c.Limits.ClaimsPerPhone; r.Rate != 5 || r.Per.D() != time.Hour || r.Burst != 5 {
		t.Fatalf("claim (burst defaults to count): %+v", r)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"x", "1/0", "1/2/3/4", "-1/60"} {
		if _, err := Load("", func(k string) string {
			if k == "RELAYD_LIMIT_WS_DESKTOP" {
				return bad
			}
			return ""
		}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
