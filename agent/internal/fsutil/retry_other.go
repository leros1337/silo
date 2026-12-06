//go:build !windows

package fsutil

// transient is always false outside Windows: rename and open never fail
// because another process has the file open.
func transient(error) bool { return false }
