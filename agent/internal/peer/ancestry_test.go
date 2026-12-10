package peer

import (
	"os"
	"os/exec"
	"runtime"
	"testing"
)

func TestDescendsFromSelf(t *testing.T) {
	if !DescendsFrom(os.Getpid(), os.Getpid()) {
		t.Fatal("a process descends from itself")
	}
}

func TestDescendsFromChild(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" && runtime.GOOS != "windows" {
		t.Skip("no process lookup on this platform")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^$")
	cmd.Env = append(os.Environ(), "SILO_PEER_SLEEP=1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	if !DescendsFrom(cmd.Process.Pid, os.Getpid()) {
		t.Fatal("child not seen as a descendant")
	}
	if DescendsFrom(os.Getpid(), cmd.Process.Pid) {
		t.Fatal("parent seen as a descendant of its child")
	}
}

func TestDescendsFromUnrelated(t *testing.T) {
	if DescendsFrom(1<<30, os.Getpid()) {
		t.Fatal("unknown pid accepted")
	}
	if DescendsFrom(os.Getpid(), 0) || DescendsFrom(0, 0) {
		t.Fatal("pid 0 accepted")
	}
}

func TestMain(m *testing.M) {
	if os.Getenv("SILO_PEER_SLEEP") != "" {
		// Child for TestDescendsFromChild: wait to be killed.
		select {}
	}
	os.Exit(m.Run())
}
