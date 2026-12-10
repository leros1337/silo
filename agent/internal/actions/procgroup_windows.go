package actions

import (
	"os"
	"os/exec"
	"unsafe"

	"golang.org/x/sys/windows"
)

// procGroup is a job object holding the child and everything it starts (git
// runs ssh through sh and silo-agent ssh-pipe). Ending the run's context
// terminates the job, and closing it kills whatever is left, so nothing
// outlives the run. A process the child starts before started assigns it
// escapes the job; git and ssh take far longer than that to start anything.
type procGroup struct{ job windows.Handle }

func newProcGroup(cmd *exec.Cmd) *procGroup {
	g := &procGroup{}
	if job, err := windows.CreateJobObject(nil, nil); err == nil {
		info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
		info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
		if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
			uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err == nil {
			g.job = job
		} else {
			_ = windows.CloseHandle(job)
		}
	}
	cmd.Cancel = func() error {
		if g.job != 0 {
			_ = windows.TerminateJobObject(g.job, 1)
		}
		return cmd.Process.Kill()
	}
	return g
}

func (g *procGroup) started(p *os.Process) {
	if g.job == 0 {
		return
	}
	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(p.Pid))
	if err != nil {
		return
	}
	defer windows.CloseHandle(h)
	_ = windows.AssignProcessToJobObject(g.job, h)
}

func (g *procGroup) close() {
	if g.job != 0 {
		_ = windows.CloseHandle(g.job) // KILL_ON_JOB_CLOSE ends what is left
		g.job = 0
	}
}
