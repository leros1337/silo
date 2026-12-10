//go:build !windows

package actions

import (
	"errors"
	"io"
	"os/exec"
)

// SSHPipe runs args[0] (ssh) with args[1:], passing stdin, stdout, stderr and
// the exit status through. Elsewhere than Windows ssh needs no help; the
// runner only uses it there.
func SSHPipe(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return sshPipeExit
	}
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, stdout, stderr
	return exitStatus(cmd.Run())
}

func exitStatus(err error) int {
	var ee *exec.ExitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &ee) && ee.ExitCode() >= 0:
		return ee.ExitCode()
	}
	return sshPipeExit
}
