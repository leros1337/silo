package msg

import (
	"encoding/base64"
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// Action describes the command a sign_request authorises (PROTOCOL.md §4.1.1).
// It is desktop-supplied: the phone shows it only when it agrees with the
// SSH user-auth data being signed.
type Action struct {
	Name    string   `json:"name"`
	Via     string   `json:"via"`
	Host    string   `json:"host"`
	User    string   `json:"user"`
	HostKey string   `json:"host_key"`
	Argv    []string `json:"argv"`
	// Dir is the local working directory (Via == ActionViaGit only).
	Dir string `json:"dir,omitempty"`
	// Caller is the local process that ran `silo-agent run`.
	Caller *Process `json:"caller,omitempty"`
}

// Action transports.
const (
	// ActionViaSSH runs Argv on Host over SSH.
	ActionViaSSH = "ssh"
	// ActionViaGit runs Argv locally in Dir; git reaches its SSH remote through the login.
	ActionViaGit = "git"
)

// FeatureAction is the phone feature flag for §4.1.1 (pair_confirm / phone_update "features").
const FeatureAction = "action"

// HasFeature reports whether a phone's features list contains f.
func HasFeature(features []string, f string) bool { return slices.Contains(features, f) }

// Limits on an action's fields, so a sign_request with an action still fits
// the fetch path comfortably.
const (
	MaxActionArgs    = 64
	MaxActionArgLen  = 1024
	MaxActionArgvLen = 4096
)

var actionNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// ValidActionName reports whether s is a valid action name.
func ValidActionName(s string) bool { return actionNameRE.MatchString(s) }

// ValidFingerprint reports whether s is a §8 SHA-256 fingerprint.
func ValidFingerprint(s string) bool {
	rest, ok := strings.CutPrefix(s, "SHA256:")
	if !ok {
		return false
	}
	b, err := base64.RawStdEncoding.DecodeString(rest)
	return err == nil && len(b) == 32
}

// Validate checks the §4.1.1 rules.
func (a *Action) Validate() error {
	if !ValidActionName(a.Name) {
		return fmt.Errorf("msg: action name %q: use 1-64 of a-z 0-9 . _ - (starting with a letter or digit)", a.Name)
	}
	switch a.Via {
	case ActionViaSSH:
		if a.Dir != "" {
			return errors.New("msg: dir is only allowed with via git")
		}
	case ActionViaGit:
		if a.Dir == "" || !(filepath.IsAbs(a.Dir) || path.IsAbs(a.Dir)) {
			return errors.New("msg: via git needs an absolute dir")
		}
	default:
		return fmt.Errorf("msg: unknown action via %q", a.Via)
	}
	if !printable(a.Host) || !printable(a.User) || a.Host == "" || a.User == "" {
		return errors.New("msg: action host and user are required")
	}
	if !ValidFingerprint(a.HostKey) {
		return errors.New("msg: action host_key must be a SHA256 fingerprint")
	}
	if len(a.Argv) == 0 || len(a.Argv) > MaxActionArgs {
		return fmt.Errorf("msg: action argv needs 1-%d elements", MaxActionArgs)
	}
	total := 0
	for i, s := range a.Argv {
		if (i == 0 && s == "") || len(s) > MaxActionArgLen || !utf8.ValidString(s) || strings.ContainsRune(s, 0) {
			return fmt.Errorf("msg: action argv[%d] is empty, too long or not valid text", i)
		}
		total += len(s)
	}
	if total > MaxActionArgvLen {
		return errors.New("msg: action argv too long")
	}
	return nil
}

func printable(s string) bool {
	if !utf8.ValidString(s) || len(s) > 255 {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == ' ' {
			return false
		}
	}
	return true
}
