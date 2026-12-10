package actions

import (
	"os"
	"path/filepath"
)

// systemSSH is Windows OpenSSH (an optional Windows feature), the client that
// speaks to the agent's named pipe; "" when it isn't installed.
func systemSSH() string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	p := filepath.Join(root, "System32", "OpenSSH", "ssh.exe")
	if fi, err := os.Stat(p); err != nil || fi.IsDir() {
		return ""
	}
	return p
}
