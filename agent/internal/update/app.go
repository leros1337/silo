package update

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// AppBundle is the macOS notification helper the darwin archives carry next
// to silo-agent (cmd/silo-notify; notify.AppName names the same bundle).
const AppBundle = "SiloAgent.app"

const (
	maxApp      = 64 << 20
	maxAppFiles = 256
)

// File is one regular file of a directory in a release archive.
type File struct {
	Path string      // slash-separated, relative to the directory
	Mode fs.FileMode // 0644 or 0755
	Data []byte
}

// ExtractDir returns the regular files under the top-level directory dir of
// a .tar.gz, at most max bytes in all, or nil when the archive has no such
// directory. The whole directory is refused if any entry in it is a link or
// other special file, escapes it, or appears twice.
func ExtractDir(tgz []byte, dir string, max int64) ([]File, error) {
	gz, err := gzip.NewReader(bytes.NewReader(tgz))
	if err != nil {
		return nil, fmt.Errorf("update: archive: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	prefix := dir + "/"
	var out []File
	seen := map[string]bool{}
	var total int64
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, fmt.Errorf("update: archive: %w", err)
		}
		name := strings.TrimPrefix(h.Name, "./")
		if !strings.HasPrefix(name, prefix) {
			continue
		}
		rel := strings.TrimSuffix(strings.TrimPrefix(name, prefix), "/")
		if rel == "" && h.Typeflag == tar.TypeDir {
			continue
		}
		if !safeRelPath(rel) {
			return nil, fmt.Errorf("update: archive entry %q has an unsafe path", h.Name)
		}
		switch h.Typeflag {
		case tar.TypeDir:
			continue
		case tar.TypeReg:
		default:
			return nil, fmt.Errorf("update: archive entry %s is not a regular file", h.Name)
		}
		if seen[strings.ToLower(rel)] {
			return nil, fmt.Errorf("update: archive lists %s twice", h.Name)
		}
		seen[strings.ToLower(rel)] = true
		if len(seen) > maxAppFiles {
			return nil, fmt.Errorf("update: %s has over %d files", dir, maxAppFiles)
		}
		if total+h.Size > max {
			return nil, fmt.Errorf("update: %s is over the %d byte limit", dir, max)
		}
		b, err := io.ReadAll(io.LimitReader(tr, max-total+1))
		if err != nil {
			return nil, fmt.Errorf("update: archive: %w", err)
		}
		if total += int64(len(b)); total > max {
			return nil, fmt.Errorf("update: %s is over the %d byte limit", dir, max)
		}
		mode := fs.FileMode(0o644)
		if h.Mode&0o111 != 0 {
			mode = 0o755
		}
		out = append(out, File{Path: rel, Mode: mode, Data: b})
	}
}

// safeRelPath reports whether p is a clean, relative, slash-separated path
// that stays inside its directory.
func safeRelPath(p string) bool {
	if p == "" || strings.HasPrefix(p, "/") || strings.Contains(p, `\`) || path.Clean(p) != p {
		return false
	}
	for _, el := range strings.Split(p, "/") {
		if el == ".." || el == "." {
			return false
		}
	}
	return true
}

// InstallApp replaces dir/SiloAgent.app with files: it writes the new bundle
// next to the old one, then swaps the two with renames, so a failure leaves
// the old bundle in place. No files means nothing to install.
func InstallApp(dir string, files []File) (err error) {
	if len(files) == 0 {
		return nil
	}
	for _, f := range files {
		if !safeRelPath(f.Path) {
			return fmt.Errorf("update: unsafe path %q in %s", f.Path, AppBundle)
		}
	}
	tmp, err := os.MkdirTemp(dir, "."+AppBundle+".new-")
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			return fmt.Errorf("update: cannot write to %s: re-run as the user who owns it (e.g. with sudo)", dir)
		}
		return err
	}
	defer func() {
		if err != nil {
			_ = os.RemoveAll(tmp)
		}
	}()
	for _, f := range files {
		if err = writeFile(filepath.Join(tmp, filepath.FromSlash(f.Path)), f.Data, f.Mode); err != nil {
			return err
		}
	}
	if err = os.Chmod(tmp, 0o755); err != nil {
		return err
	}

	dst := filepath.Join(dir, AppBundle)
	old := ""
	if _, serr := os.Lstat(dst); serr == nil {
		old = filepath.Join(dir, "."+AppBundle+".old-"+randHex())
		if err = rename(dst, old); err != nil {
			return err
		}
	}
	if err = rename(tmp, dst); err != nil {
		if old != "" {
			_ = rename(old, dst)
		}
		return err
	}
	if old != "" {
		_ = os.RemoveAll(old)
	}
	syncDir(dir)
	return nil
}

func writeFile(p string, data []byte, mode fs.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err = f.Write(data); err == nil {
		if err = f.Chmod(mode); err == nil { // past the umask
			err = f.Sync()
		}
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

func randHex() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
