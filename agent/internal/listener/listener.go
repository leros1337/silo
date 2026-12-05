// Package listener opens the local SSH agent endpoint: a unix socket on
// macOS / Linux, a named pipe on Windows.
package listener

import "errors"

var (
	// ErrInUse means another agent is already serving the address.
	ErrInUse = errors.New("silo-agent already running")
	// ErrPathTooLong means the unix socket path exceeds the OS limit.
	ErrPathTooLong = errors.New("listener: unix socket path too long")
)

// PipeSDDL is the named pipe security descriptor: protected DACL granting
// GENERIC_ALL to LocalSystem and the given user SID only.
func PipeSDDL(userSID string) string {
	return "D:P(A;;GA;;;SY)(A;;GA;;;" + userSID + ")"
}
