//go:build !windows

package actions

import (
	"os"
	"os/exec"
	"syscall"
)

// procGroup is the run's process group: the child and everything it starts
// (git's ssh included). Ending the run's context kills the whole group, and
// so does close, so nothing outlives the run.
type procGroup struct{ pid int }

func newProcGroup(cmd *exec.Cmd) *procGroup {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	return &procGroup{}
}

func (g *procGroup) started(p *os.Process) { g.pid = p.Pid }

func (g *procGroup) close() {
	if g.pid > 0 {
		_ = syscall.Kill(-g.pid, syscall.SIGKILL)
	}
}
