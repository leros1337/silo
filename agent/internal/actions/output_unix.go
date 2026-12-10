//go:build !windows

package actions

import (
	"io"
	"os/exec"
)

// childOutput collects the child's stdout and stderr (os/exec pipes).
type childOutput struct{}

func attachOutput(cmd *exec.Cmd, out io.Writer) (*childOutput, error) {
	cmd.Stdout, cmd.Stderr = out, out
	return &childOutput{}, nil
}

func (*childOutput) started() {}
func (*childOutput) finish()  {}
