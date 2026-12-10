package e2e

import (
	"os"
	"testing"

	"github.com/leros1337/silo/agent/internal/actions"
)

// The daemon under test names its own binary as git's ssh on Windows
// (silo-agent ssh-pipe); here that binary is the test binary.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == actions.SSHPipeCommand {
		os.Exit(actions.SSHPipe(os.Args[2:], os.Stdin, os.Stdout, os.Stderr))
	}
	os.Exit(m.Run())
}
