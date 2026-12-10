package notify

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

type call struct {
	name      string
	args, env []string
}

type fakeRun struct {
	calls []call
	out   func(c call) ([]byte, error)
}

func (f *fakeRun) run(_ context.Context, name string, args, env []string) ([]byte, error) {
	c := call{name, args, env}
	f.calls = append(f.calls, c)
	if f.out != nil {
		return f.out(c)
	}
	return nil, nil
}

func TestHelperPosterArgs(t *testing.T) {
	f := &fakeRun{}
	p := helperPoster{helper: "/x/SiloAgent.app/Contents/MacOS/silo-notify", run: f.run}
	if err := p.Post(Message{ID: "r1", Title: "T", Body: "-b"}); err != nil {
		t.Fatal(err)
	}
	c := f.calls[0]
	if c.name != p.helper || !slices.Equal(c.args, []string{"post", "--id", "r1", "--title", "T", "--body", "-b"}) {
		t.Fatalf("%+v", c)
	}
}

// The outcome replaces "sent" by the id notify-send printed for it.
func TestNotifySendReplaces(t *testing.T) {
	f := &fakeRun{out: func(c call) ([]byte, error) {
		if slices.Contains(c.args, "--print-id") {
			return []byte("42\n"), nil
		}
		return nil, nil
	}}
	p := newNotifySend("/usr/bin/notify-send", f.run)
	_ = p.Post(Message{ID: "r1", Title: "Approve on iPhone", Body: "-x"})
	_ = p.Post(Message{ID: "r1", Title: "Signed request", Body: "ok", Final: true})
	first, second := f.calls[0].args, f.calls[1].args
	if !slices.Contains(first, "--print-id") || first[len(first)-3] != "--" || first[len(first)-1] != "-x" {
		t.Fatalf("first %q", first)
	}
	if !slices.Contains(second, "--replace-id=42") || slices.Contains(second, "--print-id") {
		t.Fatalf("second %q", second)
	}
	if len(p.ids) != 0 {
		t.Fatalf("ids kept after the outcome: %v", p.ids)
	}
}

// libnotify before 0.7.9 has no --print-id: retry without it, once.
func TestNotifySendOldVersion(t *testing.T) {
	f := &fakeRun{out: func(c call) ([]byte, error) {
		if slices.Contains(c.args, "--print-id") {
			return nil, errors.New("notify-send: exit status 1: Unknown option --print-id")
		}
		return nil, nil
	}}
	p := newNotifySend("notify-send", f.run)
	if err := p.Post(Message{ID: "r1", Title: "T", Body: "B"}); err != nil {
		t.Fatal(err)
	}
	if err := p.Post(Message{ID: "r2", Title: "T", Body: "B"}); err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != 3 || slices.Contains(f.calls[2].args, "--print-id") {
		t.Fatalf("calls %+v", f.calls)
	}
}

func TestToast(t *testing.T) {
	f := &fakeRun{}
	p := toast{powershell: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, run: f.run}
	if err := p.Post(Message{ID: "r1", Title: `a<b & "c"`, Body: "</text><x>"}); err != nil {
		t.Fatal(err)
	}
	c := f.calls[0]
	if c.args[len(c.args)-1] != toastScript || slices.ContainsFunc(c.args, func(a string) bool { return strings.Contains(a, "a<b") }) {
		t.Fatalf("args carry data: %q", c.args)
	}
	env := strings.Join(c.env, "\n")
	if !strings.Contains(env, "SILO_TOAST_TAG=r1") || !strings.Contains(env, "SILO_TOAST_APPID="+AppID) ||
		!strings.Contains(env, `<text>a&lt;b &amp; &#34;c&#34;</text><text>&lt;/text&gt;&lt;x&gt;</text>`) {
		t.Fatalf("env %q", c.env)
	}
	if tag := toastTag(strings.Repeat("x", 100)); len(tag) != 32 {
		t.Fatalf("long tag %q", tag)
	}
}
