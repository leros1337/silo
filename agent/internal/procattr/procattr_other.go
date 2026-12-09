//go:build !windows

package procattr

import "os/exec"

func hideConsole(*exec.Cmd) {}
