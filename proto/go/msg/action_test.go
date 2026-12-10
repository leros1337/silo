package msg

import (
	"encoding/json"
	"strings"
	"testing"
)

func validAction() *Action {
	return &Action{
		Name: "prod-pull", Via: ActionViaSSH, Host: "prod", User: "deploy",
		HostKey: "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU",
		Argv:    []string{"git", "-C", "/srv/app", "pull", "--ff-only"},
	}
}

func TestActionJSONShape(t *testing.T) {
	a := validAction()
	a.Caller = &Process{PID: 4242, Name: "claude", Chain: []string{"claude", "zsh"}}
	raw, err := json.Marshal(SignContext{Desktop: "mac-studio", Action: a})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"desktop":"mac-studio","action":{"name":"prod-pull","via":"ssh","host":"prod","user":"deploy",` +
		`"host_key":"SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU","argv":["git","-C","/srv/app","pull","--ff-only"],` +
		`"caller":{"pid":4242,"name":"claude","chain":["claude","zsh"]}}}`
	if string(raw) != want {
		t.Fatalf("got  %s\nwant %s", raw, want)
	}
}

func TestSignContextOmitsAbsentAction(t *testing.T) {
	raw, _ := json.Marshal(SignContext{Desktop: "d"})
	if strings.Contains(string(raw), "action") {
		t.Fatalf("action should be omitted: %s", raw)
	}
}

func TestActionValidate(t *testing.T) {
	if err := validAction().Validate(); err != nil {
		t.Fatalf("valid ssh action rejected: %v", err)
	}
	git := &Action{Name: "silo-pull", Via: ActionViaGit, Host: "github.com", User: "git",
		HostKey: "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU", Argv: []string{"git", "pull", "--ff-only"},
		Dir: "/Users/alice/silo"}
	if err := git.Validate(); err != nil {
		t.Fatalf("valid git action rejected: %v", err)
	}
	for name, mut := range map[string]func(a *Action){
		"no name":          func(a *Action) { a.Name = "" },
		"bad name":         func(a *Action) { a.Name = "has space" },
		"unknown via":      func(a *Action) { a.Via = "local" },
		"no host":          func(a *Action) { a.Host = "" },
		"no user":          func(a *Action) { a.User = "" },
		"bad host key":     func(a *Action) { a.HostKey = "MD5:aa" },
		"no argv":          func(a *Action) { a.Argv = nil },
		"empty argv0":      func(a *Action) { a.Argv = []string{""} },
		"nul in argv":      func(a *Action) { a.Argv = []string{"git", "a\x00b"} },
		"dir on ssh":       func(a *Action) { a.Dir = "/tmp" },
		"relative git dir": func(a *Action) { a.Via = ActionViaGit; a.Dir = "silo" },
	} {
		a := validAction()
		mut(a)
		if err := a.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestFeaturesRoundTrip(t *testing.T) {
	s := `{"phone":{"id":"pid","name":"n","kem":"BA","sig":"BQ"},"keys":[],"features":["action"]}`
	var u PhoneUpdate
	if err := json.Unmarshal([]byte(s), &u); err != nil {
		t.Fatal(err)
	}
	if !HasFeature(u.Features, FeatureAction) {
		t.Fatalf("features not parsed: %+v", u.Features)
	}
	raw, _ := json.Marshal(PhoneUpdate{Phone: u.Phone, Keys: []KeyInfo{}})
	if strings.Contains(string(raw), "features") {
		t.Fatalf("empty features should be omitted: %s", raw)
	}
}
