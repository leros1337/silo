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
	s := `{"secret":"AAEC","phone":{"id":"pid","name":"Lain's iPhone","kem":"BA","sig":"BQ"},"keys":[{"name":"GitHub","blob":"Bg","policy":"biometry"}],` +
		`"grant":{"v":1,"phone":"pid","desktop":"did","iat":1764800000,"sig":"AQ"}}`
	var p PairConfirm
	if err := json.Unmarshal([]byte(s), &p); err != nil {
		t.Fatal(err)
	}
	if len(p.Secret) != 3 || p.Phone.ID != "pid" || len(p.Keys) != 1 || p.Keys[0].Policy != "biometry" ||
		p.Grant == nil || p.Grant.Desktop != "did" || p.Grant.IAT != 1764800000 {
		t.Fatalf("parsed %+v", p)
	}
	var u PhoneUpdate
	if err := json.Unmarshal([]byte(s), &u); err != nil || u.Phone.Name != "Lain's iPhone" {
		t.Fatalf("phone_update parse: %v %+v", err, u)
	}
}

// §3.4: desktops never see APNs tokens, and an absent grant is omitted.
func TestPhoneRecordsCarryNoTokenAndOmitMissingGrant(t *testing.T) {
	raw, _ := json.Marshal(PairConfirm{Secret: []byte{1}, Phone: PhoneInfo{ID: "p", Name: "n", KEM: []byte{4}, Sig: []byte{4}},
		Keys: []KeyInfo{}})
	want := `{"secret":"AQ","phone":{"id":"p","name":"n","kem":"BA","sig":"BA"},"keys":[]}`
	if string(raw) != want {
		t.Fatalf("got  %s\nwant %s", raw, want)
	}
	raw, _ = json.Marshal(PhoneUpdate{Phone: PhoneInfo{ID: "p"}, Keys: []KeyInfo{}, Grant: &Grant{V: 1, Phone: "p", Desktop: "d", IAT: 5, Sig: []byte{1}}})
	if !strings.Contains(string(raw), `"grant":{"v":1,"phone":"p","desktop":"d","iat":5,"sig":"AQ"}`) || strings.Contains(string(raw), "apns") {
		t.Fatalf("phone_update: %s", raw)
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

func TestPolicies(t *testing.T) {
	for p, label := range map[string]string{
		PolicyUserPresence: "Face ID or passcode",
		PolicyBiometry:     "Face ID only, strict",
		PolicyPresence:     "tap to approve",
	} {
		if !ValidPolicy(p) || PolicyLabel(p) != label {
			t.Fatalf("%q: valid=%v label=%q", p, ValidPolicy(p), PolicyLabel(p))
		}
	}
	if ValidPolicy("") || ValidPolicy("biometry_any") {
		t.Fatal("unknown policy accepted")
	}
}

func TestKeyStorage(t *testing.T) {
	raw, _ := json.Marshal(KeyInfo{Name: "k", Blob: []byte{1}, Policy: PolicyUserPresence})
	if strings.Contains(string(raw), "storage") {
		t.Fatalf("absent storage must be omitted: %s", raw)
	}
	raw, _ = json.Marshal(KeyInfo{Name: "k", Blob: []byte{1}, Policy: PolicyUserPresence, Storage: StorageSoftware})
	if !strings.Contains(string(raw), `"storage":"software"`) {
		t.Fatalf("%s", raw)
	}
	for s, ok := range map[string]bool{"": true, StorageSecureEnclave: true, StorageSoftware: true, "tpm": false} {
		if ValidStorage(s) != ok {
			t.Fatalf("ValidStorage(%q)", s)
		}
	}
	if !IsSoftware(StorageSoftware) || IsSoftware("") || IsSoftware(StorageSecureEnclave) {
		t.Fatal("IsSoftware")
	}
}

func TestPairAck(t *testing.T) {
	raw, _ := json.Marshal(PairAck{Status: PairAckPaired})
	if string(raw) != `{"status":"paired"}` || PairAckDeclined != "declined" {
		t.Fatalf("%s", raw)
	}
}

func TestPairRevoke(t *testing.T) {
	raw, _ := json.Marshal(PairRevoke{Reason: ReasonUnpaired})
	if string(raw) != `{"reason":"unpaired"}` {
		t.Fatalf("%s", raw)
	}
	if raw, _ := json.Marshal(PairRevoke{}); string(raw) != `{}` {
		t.Fatalf("empty reason must be omitted: %s", raw)
	}
}
