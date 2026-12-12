// Package sshconfig adds and removes a marked block in ~/.ssh/config that
// points OpenSSH at silo-agent with IdentityAgent:
//
//	# >>> silo-agent >>> (managed by `silo-agent ssh-config`; edits inside are replaced)
//	Host *
//	    IdentityAgent "/home/me/.silo/agent.sock"
//	# <<< silo-agent <<<
//
// The block goes first in the file because ssh keeps the first value it finds
// for each option. Everything outside the markers is left byte for byte.
package sshconfig

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const (
	StartMarker  = "# >>> silo-agent >>> (managed by `silo-agent ssh-config`; edits inside are replaced)"
	EndMarker    = "# <<< silo-agent <<<"
	BackupSuffix = ".silo-backup"
)

// Block is the managed block's content.
type Block struct {
	Hosts []string // Host patterns; ["*"] for every host
	Agent string   // IdentityAgent value, already quoted (see AgentValue)
	// Exec, when set, makes the block conditional: it becomes
	// `Match [host …] exec "<Exec>"`, so ssh uses the agent only while that
	// command exits 0 (`silo-agent away`). Unquoted; see ExecValue.
	Exec string
}

// AgentValue renders the agent address as an IdentityAgent argument: quoted,
// with % doubled (ssh_config tokens). Windows pipe names use forward slashes
// (//./pipe/name), which Windows maps to \\.\pipe\name; this avoids
// ssh_config's backslash-escaping rules, which differ between OpenSSH versions.
func AgentValue(goos, addr string) string {
	if goos == "windows" {
		addr = strings.ReplaceAll(addr, `\`, "/")
	}
	return `"` + strings.ReplaceAll(addr, "%", "%%") + `"`
}

// ValidateHost accepts one ssh_config Host pattern (no spaces, quotes,
// comments or newlines, which could inject other directives).
func ValidateHost(p string) error {
	if p == "" {
		return errors.New("empty host pattern")
	}
	for _, c := range p {
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune(".-_*?!:[]@%", c)
		if !ok {
			return fmt.Errorf("host pattern %q: character %q is not allowed", p, c)
		}
	}
	return nil
}

func newline(content []byte) string {
	if strings.Contains(string(content), "\r\n") {
		return "\r\n"
	}
	return "\n"
}

// ExecValue renders a command as a quoted ssh_config argument: % doubled
// (ssh_config tokens), backslashes and double quotes escaped (ssh splits the
// argument like a shell word).
func ExecValue(cmd string) string {
	r := strings.NewReplacer("%", "%%", `\`, `\\`, `"`, `\"`)
	return `"` + r.Replace(cmd) + `"`
}

// unExecValue reverses ExecValue.
func unExecValue(v string) string {
	v = strings.TrimSuffix(strings.TrimPrefix(v, `"`), `"`)
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		switch {
		case v[i] == '\\' && i+1 < len(v) && (v[i+1] == '\\' || v[i+1] == '"'):
			i++
		case v[i] == '%' && i+1 < len(v) && v[i+1] == '%':
			i++
		}
		b.WriteByte(v[i])
	}
	return b.String()
}

// render returns the block's lines.
func render(b Block) []string {
	all := len(b.Hosts) == 1 && b.Hosts[0] == "*"
	head := "Host " + strings.Join(b.Hosts, " ")
	if b.Exec != "" {
		head = "Match exec " + ExecValue(b.Exec)
		if !all {
			head = "Match host " + strings.Join(b.Hosts, ",") + " exec " + ExecValue(b.Exec)
		}
	}
	lines := []string{StartMarker, head, "    IdentityAgent " + b.Agent}
	if !all || b.Exec != "" {
		lines = append(lines, "Host *") // back to all hosts for the user's lines below
	}
	return append(lines, EndMarker)
}

// splitLines splits keeping each line's terminator.
func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	return strings.SplitAfter(s, "\n")
}

func bare(line string) string { return strings.TrimRight(line, "\r\n") }

// span is one managed block: [start, end] line indexes, inclusive.
type span struct{ start, end int }

func blocks(lines []string) ([]span, error) {
	var out []span
	start := -1
	for i, l := range lines {
		switch strings.TrimSpace(bare(l)) {
		case StartMarker:
			if start >= 0 {
				return nil, fmt.Errorf("ssh config line %d: nested silo-agent block", i+1)
			}
			start = i
		case EndMarker:
			if start < 0 {
				return nil, fmt.Errorf("ssh config line %d: silo-agent end marker without a start", i+1)
			}
			out = append(out, span{start, i})
			start = -1
		}
	}
	if start >= 0 {
		return nil, fmt.Errorf("ssh config line %d: silo-agent block has no end marker (%q); fix the file by hand", start+1, EndMarker)
	}
	return out, nil
}

// RemoveChecked deletes every managed block.
func RemoveChecked(content []byte) ([]byte, error) {
	lines := splitLines(string(content))
	spans, err := blocks(lines)
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	next := 0
	for _, s := range spans {
		for _, l := range lines[next:s.start] {
			b.WriteString(l)
		}
		next = s.end + 1
	}
	for _, l := range lines[next:] {
		b.WriteString(l)
	}
	return []byte(b.String()), nil
}

// ApplyChecked replaces any managed block with b, placed first in the file.
func ApplyChecked(content []byte, b Block) ([]byte, error) {
	rest, err := RemoveChecked(content)
	if err != nil {
		return nil, err
	}
	nl := newline(content)
	return []byte(strings.Join(render(b), nl) + nl + string(rest)), nil
}

// Apply is ApplyChecked that leaves malformed content alone; changed reports
// whether the result differs.
func Apply(content []byte, b Block) (out []byte, changed bool) {
	out, err := ApplyChecked(content, b)
	if err != nil {
		return content, false
	}
	return out, string(out) != string(content)
}

// Remove is RemoveChecked that leaves malformed content alone.
func Remove(content []byte) (out []byte, removed bool) {
	out, err := RemoveChecked(content)
	if err != nil {
		return content, false
	}
	return out, len(out) != len(content)
}

// Find returns the first managed block.
func Find(content []byte) (Block, bool, error) {
	lines := splitLines(string(content))
	spans, err := blocks(lines)
	if err != nil || len(spans) == 0 {
		return Block{}, false, err
	}
	var b Block
	for _, l := range lines[spans[0].start+1 : spans[0].end] {
		key, val := directive(bare(l))
		switch {
		case key == "host" && b.Hosts == nil:
			b.Hosts = strings.Fields(val)
		case key == "match" && b.Hosts == nil:
			b.Hosts, b.Exec = parseMatch(val)
		case key == "identityagent":
			b.Agent = val
		}
	}
	return b, true, nil
}

// parseMatch reads the `host a,b exec "cmd"` criteria render writes.
func parseMatch(val string) (hosts []string, exec string) {
	hosts = []string{"*"}
	rest := strings.TrimSpace(val)
	for rest != "" {
		var word string
		word, rest, _ = strings.Cut(rest, " ")
		rest = strings.TrimSpace(rest)
		arg := rest
		if strings.HasPrefix(rest, `"`) {
			// quoted: up to the next unescaped quote
			i := 1
			for ; i < len(rest); i++ {
				if rest[i] == '\\' {
					i++
					continue
				}
				if rest[i] == '"' {
					break
				}
			}
			arg, rest = rest[:min(i+1, len(rest))], strings.TrimSpace(rest[min(i+1, len(rest)):])
		} else {
			arg, rest, _ = strings.Cut(rest, " ")
			rest = strings.TrimSpace(rest)
		}
		switch strings.ToLower(word) {
		case "host":
			hosts = strings.Split(arg, ",")
		case "exec":
			exec = unExecValue(arg)
		}
	}
	return hosts, exec
}

// directive splits "Keyword value" / "Keyword=value" into the lower-case
// keyword and the raw value; comments and blank lines give "".
func directive(line string) (key, val string) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return "", ""
	}
	i := strings.IndexAny(line, " \t=")
	if i < 0 {
		return strings.ToLower(line), ""
	}
	key = strings.ToLower(line[:i])
	val = strings.TrimSpace(line[i:])
	val = strings.TrimSpace(strings.TrimPrefix(val, "="))
	return key, val
}

// Conflict is an IdentityAgent outside the managed block.
type Conflict struct {
	Line  int    // 1-based line in the file
	Host  string // enclosing "Host …" / "Match …" patterns, "" when global
	Value string // unquoted value
}

// Conflicts lists IdentityAgent directives outside the managed block. Those
// in earlier lines win over ours; later ones are overridden for the hosts the
// block matches.
func Conflicts(content []byte) []Conflict {
	lines := splitLines(string(content))
	spans, _ := blocks(lines)
	inBlock := func(i int) bool {
		for _, s := range spans {
			if i >= s.start && i <= s.end {
				return true
			}
		}
		return false
	}
	var out []Conflict
	host := ""
	for i, l := range lines {
		key, val := directive(bare(l))
		switch key {
		case "host", "match":
			if !inBlock(i) {
				host = val
				if key == "match" {
					host = "Match " + val
				}
			}
		case "identityagent":
			if !inBlock(i) {
				out = append(out, Conflict{Line: i + 1, Host: host, Value: strings.Trim(val, `"`)})
			}
		}
	}
	return out
}

// ---- files ----

// target follows a symlinked config (dotfile managers) to the real file.
func target(path string) (string, error) {
	fi, err := os.Lstat(path)
	if err != nil || fi.Mode()&fs.ModeSymlink == 0 {
		return path, nil
	}
	return filepath.EvalSymlinks(path)
}

// InstallFile writes b into the ssh config at path, creating ~/.ssh (0700)
// and the file (0600) if needed. An existing file keeps its mode, is backed up
// to path+BackupSuffix and is replaced atomically.
func InstallFile(path string, b Block) (changed bool, err error) {
	return rewrite(path, true, func(c []byte) ([]byte, error) { return ApplyChecked(c, b) })
}

// UninstallFile removes the managed block; a missing file is not an error.
func UninstallFile(path string) (removed bool, err error) {
	return rewrite(path, false, RemoveChecked)
}

func rewrite(path string, create bool, edit func([]byte) ([]byte, error)) (bool, error) {
	real, err := target(path)
	if err != nil {
		return false, err
	}
	old, err := os.ReadFile(real)
	exists := err == nil
	switch {
	case errors.Is(err, fs.ErrNotExist) && !create:
		return false, nil
	case err != nil && !errors.Is(err, fs.ErrNotExist):
		return false, err
	}
	updated, err := edit(old)
	if err != nil {
		return false, fmt.Errorf("%s: %w", real, err)
	}
	if string(updated) == string(old) {
		return false, nil
	}
	mode := fs.FileMode(0o600)
	if exists {
		st, err := os.Stat(real)
		if err != nil {
			return false, err
		}
		mode = st.Mode().Perm()
		if err := os.WriteFile(real+BackupSuffix, old, mode); err != nil {
			return false, fmt.Errorf("backup: %w", err)
		}
	} else if err := os.MkdirAll(filepath.Dir(real), 0o700); err != nil {
		return false, err
	}
	return true, writeAtomic(real, updated, mode)
}

func writeAtomic(path string, data []byte, mode fs.FileMode) (err error) {
	f, err := os.CreateTemp(filepath.Dir(path), ".config-silo-*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = os.Remove(f.Name())
		}
	}()
	if _, err = f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err = f.Chmod(mode); err != nil {
		_ = f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
