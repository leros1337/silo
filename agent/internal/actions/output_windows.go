package actions

import (
	"io"
	"os"
	"os/exec"
	"time"
)

// childOutput gives the child an overlapped named pipe for stdout and stderr.
// Win32-OpenSSH (9.5p2) never exits after closing a stdout that is an
// anonymous pipe, which is what os/exec gives a child for an io.Writer.
type childOutput struct {
	ours, child *os.File
	out         io.Writer
	done        chan struct{}
}

func attachOutput(cmd *exec.Cmd, out io.Writer) (*childOutput, error) {
	ours, child, err := overlappedPipe(false)
	if err != nil {
		return nil, err
	}
	cmd.Stdout, cmd.Stderr = child, child
	return &childOutput{ours: ours, child: child, out: out}, nil
}

// started drops our copy of the child's end and collects the output.
func (o *childOutput) started() {
	_ = o.child.Close()
	o.child = nil
	o.done = make(chan struct{})
	go func() { _, _ = io.Copy(o.out, o.ours); close(o.done) }()
}

// finish waits briefly for the rest of the output once the child has exited.
func (o *childOutput) finish() {
	if o.child != nil {
		_ = o.child.Close()
	}
	if o.done != nil {
		select {
		case <-o.done:
		case <-time.After(2 * time.Second):
		}
	}
	_ = o.ours.Close()
}
