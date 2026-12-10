//go:build !windows

package actions

// systemSSH: outside Windows, the ssh on PATH is the one to use.
func systemSSH() string { return "" }
