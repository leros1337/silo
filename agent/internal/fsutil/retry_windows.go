package fsutil

import (
	"errors"

	"golang.org/x/sys/windows"
)

// transient reports Windows errors caused by another handle on the file:
// replacing or opening a file that someone else has open without
// FILE_SHARE_DELETE (Go's os.Open does not set it) fails briefly with these.
func transient(err error) bool {
	return errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_SHARING_VIOLATION) ||
		errors.Is(err, windows.ERROR_LOCK_VIOLATION)
}
