package listener

import (
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

// Listen opens a named pipe (e.g. \\.\pipe\silo-ssh-agent) that only the
// current user and SYSTEM may open.
func Listen(name string) (net.Listener, error) {
	// Never take over a pipe another agent is serving.
	if c, err := Dial(name, 500*time.Millisecond); err == nil {
		_ = c.Close()
		return nil, fmt.Errorf("%w (an agent is answering on %s; if it is not Silo, stop the Windows \"OpenSSH Authentication Agent\" service or use another pipe_name)", ErrInUse, name)
	}
	tok := windows.GetCurrentProcessToken()
	user, err := tok.GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("listener: current user SID: %w", err)
	}
	l, err := winio.ListenPipe(name, &winio.PipeConfig{
		SecurityDescriptor: PipeSDDL(user.User.Sid.String()),
		InputBufferSize:    64 << 10,
		OutputBufferSize:   64 << 10,
	})
	if err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_PIPE_BUSY) {
			return nil, fmt.Errorf("%w: %s (stop the Windows \"OpenSSH Authentication Agent\" service if you use its pipe name)", ErrInUse, name)
		}
		return nil, err
	}
	return l, nil
}

// Dial connects to a running agent pipe (used by `silo-agent status`).
func Dial(name string, timeout time.Duration) (net.Conn, error) {
	return winio.DialPipe(name, &timeout)
}
