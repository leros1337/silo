package msg

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSignRequestJSONShape(t *testing.T) {
	req := SignRequest{
		Key: []byte{1, 2}, Data: []byte{3}, Flags: 0, Expires: 1764800060,
		Ctx: &SignContext{
			Desktop:     "mac-studio",
			Process:     &Process{PID: 4242, Name: "git", Path: "/usr/bin/git", Chain: []string{"ssh", "git", "zsh"}},
			SessionBind: &SessionBind{HostKey: []byte{9}, Forwarded: false},
		},
		Reply: Reply{Endpoints: []string{"http://100.101.102.103:7465"}, Relay: true},
	}
	raw, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"key":"AQI","data":"Aw","flags":0,"expires":1764800060,"ctx":{"desktop":"mac-studio","process":{"pid":4242,"name":"git","path":"/usr/bin/git","chain":["ssh","git","zsh"]},"session_bind":{"host_key":"CQ","forwarded":false}},"reply":{"endpoints":["http://100.101.102.103:7465"],"relay":true}}`
	if string(raw) != want {
		t.Fatalf("got  %s\nwant %s", raw, want)
	}
}

func TestSignRequestOmitsOptionalContext(t *testing.T) {
	raw, _ := json.Marshal(SignRequest{Key: []byte{1}, Data: []byte{2}, Reply: Reply{Endpoints: []string{}}})
	if strings.Contains(string(raw), "ctx") {
		t.Fatalf("ctx should be omitted: %s", raw)
	}
	if !strings.Contains(string(raw), `"endpoints":[]`) {
		t.Fatalf("endpoints must be an array: %s", raw)
	}
}

func TestSignResponseVariants(t *testing.T) {
	for _, s := range []string{
		`{"status":"approved","signature":"AQID"}`,
		`{"status":"denied"}`,
		`{"status":"error","error":"human readable"}`,
	} {
		var r SignResponse
		if err := json.Unmarshal([]byte(s), &r); err != nil {
			t.Fatal(err)
		}
		back, _ := json.Marshal(r)
		if string(back) != s {
			t.Fatalf("round trip %s -> %s", s, back)
		}
	}
}

func TestPairConfirmParses(t *testing.T) {
	s := `{"secret":"AAEC","phone":{"id":"pid","name":"Lain's iPhone","kem":"BA","sig":"BQ","apns":"abcd","apns_env":"development"},"keys":[{"name":"GitHub","blob":"Bg","policy":"biometry"}]}`
	var p PairConfirm
	if err := json.Unmarshal([]byte(s), &p); err != nil {
		t.Fatal(err)
	}
	if len(p.Secret) != 3 || p.Phone.ID != "pid" || p.Phone.APNsEnv != "development" || len(p.Keys) != 1 || p.Keys[0].Policy != "biometry" {
		t.Fatalf("parsed %+v", p)
	}
	var u PhoneUpdate
	if err := json.Unmarshal([]byte(s), &u); err != nil || u.Phone.Name != "Lain's iPhone" {
		t.Fatalf("phone_update parse: %v %+v", err, u)
	}
}

func TestPairPayloadURLRoundTrip(t *testing.T) {
	p := PairPayload{V: 1, ID: "id", Name: "mac", OS: "darwin", KEM: []byte{4}, Sig: []byte{4, 5},
		Endpoints: []string{"http://100.1.2.3:7465"}, Relay: "https://r.example", Secret: []byte{7}, Exp: 1764800300}
	u, err := p.URL()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(u, "silo://pair?p=") {
		t.Fatalf("url %s", u)
	}
	back, err := ParsePairURL(u)
	if err != nil {
		t.Fatal(err)
	}
	if back.ID != "id" || back.Exp != p.Exp || back.Relay != p.Relay || string(back.Secret) != string(p.Secret) {
		t.Fatalf("round trip %+v", back)
	}
	for _, bad := range []string{"https://pair?p=x", "silo://pair", "silo://pair?p=!!", "silo://other?p=e30"} {
		if _, err := ParsePairURL(bad); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
}

func TestOptionalFieldsAreOmitted(t *testing.T) {
	raw, _ := json.Marshal(PairPayload{V: 1, Endpoints: []string{}})
	if strings.Contains(string(raw), "relay") {
		t.Fatalf("empty relay must be omitted: %s", raw)
	}
	raw, _ = json.Marshal(SignRequest{Ctx: &SignContext{Desktop: "mac"}, Reply: Reply{Endpoints: []string{}}})
	if strings.Contains(string(raw), "session_bind") || strings.Contains(string(raw), "process") {
		t.Fatalf("absent ctx members must be omitted: %s", raw)
	}
	raw, _ = json.Marshal(Process{PID: 7})
	if string(raw) != `{"pid":7}` {
		t.Fatalf("empty process fields must be omitted: %s", raw)
	}
}

func TestFetchJSONShape(t *testing.T) {
	raw, _ := json.Marshal(Fetch{V: 1, From: "d", To: "p", ID: "i", Endpoints: []string{"http://x:1"}, Relay: true})
	want := `{"v":1,"from":"d","to":"p","id":"i","endpoints":["http://x:1"],"relay":true}`
	if string(raw) != want {
		t.Fatalf("got %s", raw)
	}
}
