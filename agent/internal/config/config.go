// Package config locates the per-user Silo directory and loads config.json
// and identity.json.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/leros1337/silo/agent/internal/fsutil"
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
	Endpoints      []string `json:"endpoints,omitempty"`
	RelayURL       string   `json:"relay_url,omitempty"`
	RequestTimeout Duration `json:"request_timeout"`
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
	c.fill()
	return c, nil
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
