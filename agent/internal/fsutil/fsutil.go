// Package fsutil holds small file helpers shared by the agent's state files.
package fsutil

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// retryFor bounds how long a Windows rename or read waits for another
// process (e.g. `silo-agent pair` polling pairing.json while the daemon
// writes it) to let go of the file.
const retryFor = 2 * time.Second

// retry runs op until it succeeds, fails with a non-transient error, or
// retryFor has passed.
func retry(op func() error) error { return retryWith(op, transient, retryFor) }

func retryWith(op func() error, transient func(error) bool, budget time.Duration) error {
	deadline := time.Now().Add(budget)
	delay := time.Millisecond
	for {
		err := op()
		if err == nil || !transient(err) || time.Now().After(deadline) {
			return err
		}
		time.Sleep(delay)
		if delay < 50*time.Millisecond {
			delay *= 2
		}
	}
}

// ReadFile is os.ReadFile that, on Windows, rides out a concurrent atomic
// replace of the file by another process.
func ReadFile(path string) ([]byte, error) {
	var raw []byte
	err := retry(func() error {
		var err error
		raw, err = os.ReadFile(path)
		return err
	})
	return raw, err
}

// Remove deletes path; a missing file is not an error. On Windows it rides
// out another process briefly holding the file open (e.g. the daemon reading
// pairing.json while `silo-agent pair` cleans up).
func Remove(path string) error {
	err := retry(func() error { return os.Remove(path) })
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// WriteFileAtomic writes data to a temp file in the same directory and renames
// it over path, so readers in other processes never see a partial file. The
// parent directory is created with mode 0700 if missing.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(perm); err != nil && !isWindows() {
		return err
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := retry(func() error { return os.Rename(tmp, path) }); err != nil {
		return err
	}
	ok = true
	return nil
}

func isWindows() bool { return os.PathSeparator == '\\' }

// WipeAndRemove overwrites a file with zeros, fsyncs it and removes it. It is
// best-effort scrubbing (journaling / SSD remapping may keep old blocks), used
// for the legacy plaintext identity after migration.
func WipeAndRemove(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.WriteAt(make([]byte, st.Size()), 0); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return Remove(path)
}
