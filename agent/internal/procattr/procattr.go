// Package procattr sets platform process attributes on child commands.
package procattr

import "os/exec"

// HideConsole stops a console child (tailscale.exe, schtasks.exe, ...) from
// opening a console window on Windows. Without it, a child started from the
// windowless silo-agentw flashes a terminal window every time it runs. It is a
// no-op on other systems.
func HideConsole(cmd *exec.Cmd) *exec.Cmd {
	hideConsole(cmd)
	return cmd
}
