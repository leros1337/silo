// Package config locates the per-user Silo directory and loads config.json
// and identity.json.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/leros1337/silo/agent/internal/fsutil"
	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/proto"
)

const (
	DefaultPort     = 7465
	DefaultTimeout  = 60 * time.Second
	DefaultPipeName = `\\.\pipe\silo-ssh-agent`
	// OpenSSHPipeName is the pipe Windows' built-in OpenSSH client uses by default.
	OpenSSHPipeName = `\\.\pipe\openssh-ssh-agent`
)

// Dir returns the per-user config directory: $SILO_HOME if set, else
// macOS ~/Library/Application Support/silo, Windows %AppData%\silo,
// Linux $XDG_CONFIG_HOME/silo (or ~/.config/silo).
func Dir() (string, error) {
	if d := os.Getenv("SILO_HOME"); d != "" {
		return d, nil
	}
	return DefaultDir()
}

// DefaultDir is the per-OS config directory, ignoring $SILO_HOME.
func DefaultDir() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "silo"), nil
}

// Paths names the files inside the config directory.
type Paths struct{ Dir string }

func (p Paths) Config() string   { return filepath.Join(p.Dir, "config.json") }
func (p Paths) Identity() string { return filepath.Join(p.Dir, "identity.json") }
func (p Paths) Phones() string   { return filepath.Join(p.Dir, "phones.json") }
func (p Paths) Pairing() string  { return filepath.Join(p.Dir, "pairing.json") }

// Actions lists the commands `silo-agent action run` may start (§4.1.1).
func (p Paths) Actions() string { return filepath.Join(p.Dir, "actions.json") }

// Tombstones lists unpaired phones still to be told (pair_revoke, §4.5).
func (p Paths) Tombstones() string { return filepath.Join(p.Dir, "tombstones.json") }

// RelayMoves lists phones being moved to another relay (§4.6).
func (p Paths) RelayMoves() string { return filepath.Join(p.Dir, "relay-moves.json") }

// State is the running daemon's live state (endpoints), read by `status`.
func (p Paths) State() string { return filepath.Join(p.Dir, "agent-state.json") }

// Duration encodes as a Go duration string ("60s") in JSON.
type Duration time.Duration

func (d Duration) D() time.Duration { return time.Duration(d) }

func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(time.Duration(d).String()) }

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

// DefaultRelayURL is the hosted relay Worker that `silo-agent init` configures
// for a new desktop unless --relay says otherwise.
const DefaultRelayURL = "https://silo-relay.neechan.pro"

// Config is config.json.
type Config struct {
	// Name is shown on the phone (defaults to the hostname).
	Name string `json:"name,omitempty"`
	// ListenAddr is the inbox listen IP. Empty = all Tailscale addresses.
	ListenAddr string `json:"listen_addr,omitempty"`
	Port       int    `json:"port"`
	// Endpoints overrides the advertised reply endpoints (e.g. for dev setups).
	Endpoints []string `json:"endpoints,omitempty"`
	// RelayURL is the primary relay (the one in the pairing link).
	RelayURL string `json:"relay_url,omitempty"`
	// BackupRelays follow the primary, in order (PROTOCOL.md §6.8). Use
	// Relays for the whole list.
	BackupRelays   []string `json:"backup_relays,omitempty"`
	RequestTimeout Duration `json:"request_timeout"`
	// RelayWarnings lists backup relays Load left out (not https, listed
	// twice, too many, no primary). Not saved; commands report them.
	RelayWarnings []string `json:"-"`
	// SocketPath is the unix agent socket (macOS / Linux).
	SocketPath string `json:"socket_path,omitempty"`
	// PipeName is the Windows named pipe.
	PipeName string `json:"pipe_name,omitempty"`
	LogLevel string `json:"log_level,omitempty"`
	// IdentityStore is where the private keys live: auto | keychain | dpapi | file.
	IdentityStore string `json:"identity_store,omitempty"`
	// MaxPendingRequests caps concurrent sign requests waiting for the phone (default 8).
	MaxPendingRequests int `json:"max_pending_requests,omitempty"`
	// SignRequestsPerMinute caps sign requests per key (default 30).
	SignRequestsPerMinute int `json:"sign_requests_per_minute,omitempty"`
	// Notifications turns desktop notifications for sign requests on or off
	// (absent = on). Use NotificationsOn.
	Notifications *bool `json:"notifications,omitempty"`
	// AwayIdle is how long without keyboard or mouse input counts as away
	// (`silo-agent away`, commit signing). Default 60s; use AwayThreshold.
	AwayIdle Duration `json:"away_idle,omitempty"`
	// SignKey picks the phone key for commit signatures made while away: a
	// key name or SHA256 fingerprint. Default: the best key the agent offers.
	SignKey string `json:"sign_key,omitempty"`
	// SignFallback is the ssh-keygen-compatible signer used when not away,
	// e.g. 1Password's op-ssh-sign. Default: op-ssh-sign when 1Password is
	// installed, else ssh-keygen (which signs with SSH_AUTH_SOCK's agent).
	SignFallback string `json:"sign_fallback,omitempty"`
}

// DefaultAwayIdle is the AwayIdle default.
const DefaultAwayIdle = 60 * time.Second

// AwayThreshold is AwayIdle or its default.
func (c Config) AwayThreshold() time.Duration {
	if c.AwayIdle <= 0 {
		return DefaultAwayIdle
	}
	return c.AwayIdle.D()
}

// NotificationsOn reports whether desktop notifications are on (the default).
func (c Config) NotificationsOn() bool { return c.Notifications == nil || *c.Notifications }

// SetNotifications turns desktop notifications on or off; on is stored as
// absent, the default.
func (c *Config) SetNotifications(on bool) {
	if on {
		c.Notifications = nil
		return
	}
	off := false
	c.Notifications = &off
}

// Defaults returns the built-in configuration.
func Defaults() Config {
	c := Config{}
	c.fill()
	return c
}

func (c *Config) fill() {
	if c.Name == "" {
		c.Name = hostname()
	}
	if c.Port == 0 {
		c.Port = DefaultPort
	}
	if c.RequestTimeout <= 0 {
		c.RequestTimeout = Duration(DefaultTimeout)
	}
	if c.SocketPath == "" {
		c.SocketPath = "~/.silo/agent.sock"
	}
	c.SocketPath = expandHome(c.SocketPath)
	if c.PipeName == "" {
		c.PipeName = DefaultPipeName
	}
	if c.IdentityStore == "" {
		c.IdentityStore = "auto"
	}
}

// AgentAddress is the socket path (unix) or pipe name (Windows).
func (c Config) AgentAddress() string {
	if runtime.GOOS == "windows" {
		return c.PipeName
	}
	return c.SocketPath
}

// Load reads config.json from dir; a missing file yields defaults.
func Load(dir string) (Config, error) {
	var c Config
	raw, err := os.ReadFile(Paths{dir}.Config())
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return Config{}, err
	default:
		if err := json.Unmarshal(raw, &c); err != nil {
			return Config{}, fmt.Errorf("config.json: %w", err)
		}
	}
	c.checkBackups()
	c.fill()
	return c, nil
}

// checkBackups drops backup relays a phone would reject, so a hand-edited
// config.json never stops the agent or the commands that fix it (the
// primary is kept as is, as v1.1 did). What was dropped is in RelayWarnings.
func (c *Config) checkBackups() {
	if len(c.BackupRelays) == 0 {
		c.BackupRelays = nil
		return
	}
	warn := func(format string, a ...any) { c.RelayWarnings = append(c.RelayWarnings, fmt.Sprintf(format, a...)) }
	switch {
	case c.RelayURL == "":
		warn("backup_relays ignored: no relay_url (primary) is set")
		c.BackupRelays = nil
		return
	case !msg.ValidRelayURL(c.RelayURL):
		warn("backup_relays ignored: the primary relay_url %q must be an https URL when backups are set", c.RelayURL)
		c.BackupRelays = nil
		return
	}
	seen := map[string]bool{msg.NormalizeRelayURL(c.RelayURL): true}
	var keep []string
	for _, b := range c.BackupRelays {
		n := msg.NormalizeRelayURL(b)
		switch {
		case !msg.ValidRelayURL(b):
			warn("backup relay %q ignored: backups need an https URL with an ASCII host", b)
		case seen[n]:
			warn("backup relay %q ignored: listed twice", b)
		case len(keep)+1 >= msg.MaxRelays:
			warn("backup relay %q ignored: at most %d backups", b, msg.MaxRelays-1)
		default:
			seen[n] = true
			keep = append(keep, b)
		}
	}
	c.BackupRelays = keep
}

// Relays is the desktop's relay list: the primary, then the backups (§6.8).
// Empty when no relay is configured.
func (c Config) Relays() []string {
	if c.RelayURL == "" {
		return nil
	}
	return append([]string{c.RelayURL}, c.BackupRelays...)
}

// SetRelays replaces the relay list; the first entry becomes the primary.
func (c *Config) SetRelays(list []string) {
	c.RelayURL, c.BackupRelays = "", nil
	if len(list) > 0 {
		c.RelayURL = list[0]
	}
	if len(list) > 1 {
		c.BackupRelays = slices.Clone(list[1:])
	}
}

// ValidateRelays checks a relay list: at most msg.MaxRelays entries,
// pairwise distinct after msg.NormalizeRelayURL, ASCII hosts. With backups
// every relay must be https (phones reject the whole list otherwise); a
// single relay may be plain http, for local development relays.
func ValidateRelays(list []string) error {
	if len(list) > msg.MaxRelays {
		return fmt.Errorf("%d relays; at most %d (a primary and %d backups)", len(list), msg.MaxRelays, msg.MaxRelays-1)
	}
	seen := map[string]bool{}
	for _, r := range list {
		if !ValidRelayURL(r) {
			return fmt.Errorf("invalid relay URL %q (https://…)", r)
		}
		if len(list) > 1 && !msg.ValidRelayURL(r) {
			return fmt.Errorf("relay %q: with backup relays every relay must be an https URL (plain http only works for a single development relay)", r)
		}
		n := msg.NormalizeRelayURL(r)
		if seen[n] {
			return fmt.Errorf("relay %s is listed twice", r)
		}
		seen[n] = true
	}
	return nil
}

// ValidRelayURL reports whether s is usable as a relay URL: http or https
// with an ASCII host (http only for a single development relay, see
// ValidateRelays).
func ValidRelayURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Hostname() != "" && msg.ASCIIHost(u.Hostname())
}

// SameRelay compares relay URLs after normalisation (§6.8).
func SameRelay(a, b string) bool { return msg.NormalizeRelayURL(a) == msg.NormalizeRelayURL(b) }

// SameRelays compares relay lists, order included.
func SameRelays(a, b []string) bool {
	return slices.EqualFunc(a, b, SameRelay)
}

// Save writes config.json (mode 0600).
func Save(dir string, c Config) error {
	raw, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(Paths{dir}.Config(), append(raw, '\n'), 0o600)
}

// LoadOrCreateIdentity loads the desktop identity, generating and saving a new
// one (mode 0600) if the file does not exist. A corrupt file is an error, never
// silently replaced (that would unpair every phone).
//
// TODO(v2): protect the private keys with DPAPI (Windows) / Keychain (macOS)
// instead of a plain 0600 file.
func LoadOrCreateIdentity(path string) (*proto.Identity, bool, error) {
	raw, err := os.ReadFile(path)
	if err == nil {
		var id proto.Identity
		if err := json.Unmarshal(raw, &id); err != nil {
			return nil, false, fmt.Errorf("%s: %w", path, err)
		}
		return &id, false, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, false, err
	}
	id, err := proto.GenerateIdentity()
	if err != nil {
		return nil, false, err
	}
	raw, err = json.Marshal(id)
	if err != nil {
		return nil, false, err
	}
	if err := fsutil.WriteFileAtomic(path, raw, 0o600); err != nil {
		return nil, false, err
	}
	return id, true, nil
}

func hostname() string {
	h, err := os.Hostname()
	if err != nil || h == "" {
		return "desktop"
	}
	return strings.TrimSuffix(h, ".local")
}

func expandHome(p string) string {
	if p != "~" && !strings.HasPrefix(p, "~/") && !strings.HasPrefix(p, `~\`) {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return p
	}
	return filepath.Join(home, p[1:])
}
