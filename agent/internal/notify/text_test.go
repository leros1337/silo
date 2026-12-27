package notify

import (
	"errors"
	"strings"
	"testing"

	"github.com/leros1337/silo/agent/internal/broker"
	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/sshwire"
)

func login(kind broker.EventKind) broker.Event {
	return broker.Event{Kind: kind, ID: "r1", Phone: "iPhone", Key: "github",
		Process: &msg.Process{PID: 9, Name: "ssh"},
		Data:    sshwire.Classification{Kind: sshwire.KindUserAuth, User: "git"}}
}

func TestTextForEachKind(t *testing.T) {
	cases := []struct {
		e           broker.Event
		title, body string
	}{
		{login(broker.EventSent), "Approve on iPhone", "SSH login as git from ssh · key github"},
		{login(broker.EventApproved), "Signed request from ssh", "Using key github · approved on iPhone"},
		{login(broker.EventDenied), "Denied on iPhone", "SSH login as git from ssh · key github"},
		{login(broker.EventExpired), "Request expired", "iPhone did not answer · SSH login as git from ssh"},
		{login(broker.EventCancelled), "Request cancelled", "ssh closed the connection"},
	}
	for _, c := range cases {
		m, ok := Text(c.e)
		if !ok || m.ID != "r1" || m.Title != c.title || m.Body != c.body || m.Final != (c.e.Kind != broker.EventSent) {
			t.Errorf("%s: %+v", c.e.Kind, m)
		}
	}
	failed := login(broker.EventFailed)
	failed.Err = errors.New("silo: push to iPhone: relay down")
	if m, _ := Text(failed); m.Title != "Request failed" || m.Body != "push to iPhone: relay down" {
		t.Errorf("failed: %+v", m)
	}
}

func TestTextWhatIsSigned(t *testing.T) {
	e := login(broker.EventSent)
	for _, c := range []struct {
		data sshwire.Classification
		want string
	}{
		{sshwire.Classification{Kind: sshwire.KindUserAuth}, "SSH login from ssh"},
		{sshwire.Classification{Kind: sshwire.KindSSHSIG, Namespace: "git"}, "Git signature from ssh"},
		{sshwire.Classification{Kind: sshwire.KindSSHSIG, Namespace: "file"}, "File signature from ssh"},
		{sshwire.Classification{Kind: sshwire.KindSSHSIG, Namespace: "x@y.z"}, "Signature (x@y.z) from ssh"},
		{sshwire.Classification{Kind: sshwire.KindPAM, PAM: &sshwire.PAMRequest{Service: "sudo", Host: "web1"}}, "sudo on web1 from ssh"},
		{sshwire.Classification{Kind: sshwire.KindPAM, PAM: &sshwire.PAMRequest{Service: "sudo", Host: "a\nb\x1b"}}, "sudo on a b from ssh"},
		{sshwire.Classification{Kind: sshwire.KindPAM, PAM: &sshwire.PAMRequest{}}, "PAM on an unnamed server from ssh"},
		{sshwire.Classification{Kind: sshwire.KindPAM}, "Signature from ssh"},
		{sshwire.Classification{Kind: sshwire.KindUnknown}, "Signature from ssh"},
	} {
		e.Data = c.data
		if m, _ := Text(e); !strings.HasPrefix(m.Body, c.want+" · ") {
			t.Errorf("%+v: %q", c.data, m.Body)
		}
	}
	e.Process = nil
	if m, _ := Text(e); !strings.Contains(m.Body, "from an SSH client") {
		t.Errorf("no process: %q", m.Body)
	}
}

func TestTextAction(t *testing.T) {
	e := login(broker.EventSent)
	e.Action = &msg.Action{Name: "app-pull", Argv: []string{"git", "pull", "--ff-only"}}
	if m, _ := Text(e); m.Body != "Action app-pull: git pull --ff-only · key github" {
		t.Errorf("sent: %q", m.Body)
	}
	e.Kind = broker.EventApproved
	if m, _ := Text(e); m.Title != "Approved action app-pull" || m.Body != "Using key github · approved on iPhone" {
		t.Errorf("approved: %+v", m)
	}
}

// Process names come from the requesting program: control characters are
// dropped and long names cut, so they can't fake extra lines or flood.
func TestTextSanitizesProcessName(t *testing.T) {
	e := login(broker.EventApproved)
	e.Process.Name = "evil\nApproved\x1b[31m" + strings.Repeat("x", 200)
	m, _ := Text(e)
	if strings.ContainsAny(m.Title, "\n\x1b") || len([]rune(m.Title)) > 100 || !strings.HasSuffix(m.Title, "…") {
		t.Errorf("title %q", m.Title)
	}
}

func TestTextDropsExe(t *testing.T) {
	e := login(broker.EventApproved)
	e.Process.Name = "ssh.EXE"
	if m, _ := Text(e); m.Title != "Signed request from ssh" {
		t.Errorf("%q", m.Title)
	}
	e.Process.Name = ".exe"
	if m, _ := Text(e); m.Title != "Signed request from .exe" {
		t.Errorf("bare .exe: %q", m.Title)
	}
}
