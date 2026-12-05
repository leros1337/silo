//go:build !windows

package service

// NewWinHooks is only available on Windows.
func NewWinHooks(string) WinHooks { return nil }
