package actions

import (
	"errors"
	"fmt"
	"io"
	"os/exec"
	"time"

	"github.com/leros1337/silo/agent/internal/procattr"
)

// SSHPipe runs args[0] (ssh) with args[1:] on overlapped named pipes, copying
// stdin and stdout to and from them, and passes stderr and the exit status
// through. git hands its ssh anonymous pipes, on which Win32-OpenSSH (9.5p2)
// blocks its event loop reading stdin while git waits for the server: the
// fetch never starts.
func SSHPipe(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return sshPipeExit
	}
	inOurs, inChild, err := overlappedPipe(true)
	if err != nil {
		fmt.Fprintln(stderr, "silo-agent ssh-pipe:", err)
		return sshPipeExit
	}
	defer inOurs.Close()
	outOurs, outChild, err := overlappedPipe(false)
	if err != nil {
		_ = inChild.Close()
		fmt.Fprintln(stderr, "silo-agent ssh-pipe:", err)
		return sshPipeExit
	}
	defer outOurs.Close()

	// No console of its own: silo-agentw.exe has none to share.
	cmd := procattr.HideConsole(exec.Command(args[0], args[1:]...))
	cmd.Stdin, cmd.Stdout, cmd.Stderr = inChild, outChild, stderr
	err = cmd.Start()
	_ = inChild.Close()
	_ = outChild.Close()
	if err != nil {
		fmt.Fprintln(stderr, "silo-agent ssh-pipe:", err)
		return sshPipeExit
	}
	go func() {
		_, _ = io.Copy(inOurs, stdin)
		_ = inOurs.Close() // EOF for ssh
	}()
	copied := make(chan struct{})
	go func() { _, _ = io.Copy(stdout, outOurs); close(copied) }()
	err = cmd.Wait()
	select {
	case <-copied:
	case <-time.After(2 * time.Second):
	}
	var ee *exec.ExitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &ee) && ee.ExitCode() >= 0:
		return ee.ExitCode()
	}
	return sshPipeExit
}
