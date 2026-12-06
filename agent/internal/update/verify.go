package update

import (
	"archive/tar"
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
