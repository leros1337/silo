package fsutil

import (
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// lockWait bounds how long Lock waits for another process.
const lockWait = 10 * time.Second

// Lock takes an exclusive, advisory, cross-process lock for a state file
// (on path+".lock", which is left in place) and returns its release. The
// daemon and CLI commands both read-modify-write phones.json,
// tombstones.json and relay-moves.json; without this, one process's write
// can undo the other's.
func Lock(path string) (unlock func(), err error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(lockWait)
	for {
		ok, err := tryLock(f)
		if err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("lock %s: %w", path, err)
		}
		if ok {
			return func() { unlockFile(f); _ = f.Close() }, nil
		}
		if time.Now().After(deadline) {
			_ = f.Close()
			return nil, fmt.Errorf("lock %s: still held by another process after %s", path, lockWait)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
