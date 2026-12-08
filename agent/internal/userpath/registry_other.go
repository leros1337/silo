//go:build !windows

package userpath

// UserRegistry is the Windows user Path; elsewhere it is never used.
type UserRegistry struct{}

func (UserRegistry) Get() (string, bool, error) { return "", false, errUnsupported }
func (UserRegistry) Set(string) error           { return errUnsupported }
func (UserRegistry) Delete() error              { return errUnsupported }
func (UserRegistry) Broadcast()                 {}
