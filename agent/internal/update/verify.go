package update

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
)

// ErrNoKeys means this build carries no release signing key, so nothing it
// downloads can be trusted.
var ErrNoKeys = errors.New("update: this build has no release signing key; download the release manually and check it with `gh attestation verify`")

// ParsePublicKeys decodes base64 raw ed25519 public keys.
func ParsePublicKeys(b64 []string) ([]ed25519.PublicKey, error) {
	keys := make([]ed25519.PublicKey, 0, len(b64))
	for _, s := range b64 {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
		if err != nil {
			return nil, fmt.Errorf("update: release key %q: %w", s, err)
		}
		if len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("update: release key %q: %d bytes, want %d", s, len(raw), ed25519.PublicKeySize)
		}
		keys = append(keys, ed25519.PublicKey(raw))
	}
	return keys, nil
}

// VerifySignature checks an ed25519 signature (raw 64 bytes, or base64 of
// them) over data against any of keys.
func VerifySignature(data, sig []byte, keys []ed25519.PublicKey) error {
	if len(keys) == 0 {
		return ErrNoKeys
	}
	raw := sig
	if len(sig) != ed25519.SignatureSize {
		d, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sig)))
		if err != nil || len(d) != ed25519.SignatureSize {
			return errors.New("update: malformed release signature")
		}
		raw = d
	}
	for _, k := range keys {
		if ed25519.Verify(k, data, raw) {
			return nil
		}
	}
	return errors.New("update: release signature does not match any trusted key")
}

// ParseChecksums reads `sha256sum` output: "<64 hex>  <name>" (or " *<name>").
func ParseChecksums(data []byte) (map[string]string, error) {
	out := map[string]string{}
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		sum, name, ok := strings.Cut(line, " ")
		name = strings.TrimPrefix(strings.TrimPrefix(name, " "), "*")
		if !ok || name == "" || len(sum) != 64 || strings.ContainsAny(name, `/\`) || name == ".." {
			return nil, fmt.Errorf("update: checksums line %d is malformed", i+1)
		}
		if _, err := hex.DecodeString(sum); err != nil {
			return nil, fmt.Errorf("update: checksums line %d: %w", i+1, err)
		}
		if _, dup := out[name]; dup {
			return nil, fmt.Errorf("update: checksums list %s twice", name)
		}
		out[name] = strings.ToLower(sum)
	}
	return out, nil
}

// ExtractBinary returns the top-level regular file name from a .tar.gz,
// refusing anything larger than max bytes.
func ExtractBinary(tgz []byte, name string, max int64) ([]byte, error) {
	gz, err := gzip.NewReader(bytes.NewReader(tgz))
	if err != nil {
		return nil, fmt.Errorf("update: archive: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("update: archive has no %s", name)
		}
		if err != nil {
			return nil, fmt.Errorf("update: archive: %w", err)
		}
		if strings.TrimPrefix(h.Name, "./") != name || h.Typeflag != tar.TypeReg {
			continue
		}
		if h.Size > max {
			return nil, fmt.Errorf("update: %s is %d bytes, over the %d limit", name, h.Size, max)
		}
		b, err := io.ReadAll(io.LimitReader(tr, max+1))
		if err != nil {
			return nil, fmt.Errorf("update: archive: %w", err)
		}
		if int64(len(b)) > max {
			return nil, fmt.Errorf("update: %s is over the %d byte limit", name, max)
		}
		return b, nil
	}
}

// ExtractZip returns the top-level regular files names from a .zip, each at
// most max bytes. The whole archive is refused if any entry has an absolute
// or parent-relative path (with / or \), appears twice, or if a wanted name
// is missing or not a regular file.
func ExtractZip(arc []byte, names []string, max int64) (map[string][]byte, error) {
	zr, err := zip.NewReader(bytes.NewReader(arc), int64(len(arc)))
	if err != nil && !errors.Is(err, zip.ErrInsecurePath) {
		return nil, fmt.Errorf("update: archive: %w", err)
	}
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	seen := map[string]bool{}
	out := map[string][]byte{}
	for _, f := range zr.File {
		name, ok := zipEntryName(f.Name)
		if !ok {
			return nil, fmt.Errorf("update: archive entry %q has an unsafe path", f.Name)
		}
		if seen[strings.ToLower(name)] {
			return nil, fmt.Errorf("update: archive lists %s twice", name)
		}
		seen[strings.ToLower(name)] = true
		if !want[name] {
			continue
		}
		if !f.Mode().IsRegular() {
			return nil, fmt.Errorf("update: archive entry %s is not a regular file", name)
		}
		if f.UncompressedSize64 > uint64(max) {
			return nil, fmt.Errorf("update: %s is %d bytes, over the %d limit", name, f.UncompressedSize64, max)
		}
		rc, err := f.Open()
		if err != nil {
			return nil, fmt.Errorf("update: archive: %w", err)
		}
		b, err := io.ReadAll(io.LimitReader(rc, max+1))
		_ = rc.Close()
		if err != nil {
			return nil, fmt.Errorf("update: archive: %w", err)
		}
		if int64(len(b)) > max {
			return nil, fmt.Errorf("update: %s is over the %d byte limit", name, max)
		}
		out[name] = b
	}
	for _, n := range names {
		if _, ok := out[n]; !ok {
			return nil, fmt.Errorf("update: archive has no %s", n)
		}
	}
	return out, nil
}

// zipEntryName normalises an entry name ("./a", "a\\b" -> "a/b") and reports
// whether it stays inside the extraction directory.
func zipEntryName(raw string) (string, bool) {
	n := strings.ReplaceAll(raw, `\`, "/")
	if n == "" || strings.HasPrefix(n, "/") || (len(n) >= 2 && n[1] == ':') {
		return "", false
	}
	for _, el := range strings.Split(n, "/") {
		if el == ".." {
			return "", false
		}
	}
	for strings.HasPrefix(n, "./") {
		n = n[2:]
	}
	return strings.TrimSuffix(n, "/"), n != ""
}
