package sshwire

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
)

// Vectors for proto/vectors/ssh.json. Binary fields are unpadded base64url.

type sshVectorKey struct {
	Priv        string `json:"priv"`
	X963        string `json:"x963"`
	Blob        string `json:"blob"`
	Fingerprint string `json:"fingerprint"`
}

type sshVectorSig struct {
	RawRS string `json:"raw_rs"`
	Blob  string `json:"blob"`
}

type sshVectorData struct {
	Name     string         `json:"name"`
	Data     string         `json:"data"`
	Expected Classification `json:"expected"`
}

type sshVectorFile struct {
	Description string          `json:"description"`
	Key         sshVectorKey    `json:"key"`
	HostKey     sshVectorKey    `json:"host_key"`
	Signatures  []sshVectorSig  `json:"signatures"`
	Data        []sshVectorData `json:"data"`
}

var b64u = base64.RawURLEncoding

func vecKey(label string) (sshVectorKey, error) {
	s := sha256.Sum256([]byte("silo test vector " + label))
	k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), s[:])
	if err != nil {
		return sshVectorKey{}, err
	}
	x963, _ := k.PublicKey.Bytes()
	blob := PublicKeyBlob(x963)
	return sshVectorKey{Priv: b64u.EncodeToString(s[:]), X963: b64u.EncodeToString(x963),
		Blob: b64u.EncodeToString(blob), Fingerprint: Fingerprint(blob)}, nil
}

func GenerateVectors() ([]byte, error) {
	key, err := vecKey("ssh key")
	if err != nil {
		return nil, err
	}
	host, err := vecKey("ssh host key")
	if err != nil {
		return nil, err
	}
	keyBlob, _ := b64u.DecodeString(key.Blob)
	hostBlob, _ := b64u.DecodeString(host.Blob)

	var sigs []sshVectorSig
	for _, raw := range [][]byte{
		append(bytes.Repeat([]byte{0x11}, 32), bytes.Repeat([]byte{0x22}, 32)...),                                      // plain
		append(append([]byte{0x80}, bytes.Repeat([]byte{0x01}, 31)...), bytes.Repeat([]byte{0xff}, 32)...),             // high bit -> 0x00 prefix
		append(append([]byte{0x00, 0x00, 0x05}, bytes.Repeat([]byte{0x01}, 29)...), bytes.Repeat([]byte{0x7f}, 32)...), // leading zeros stripped
	} {
		sigs = append(sigs, sshVectorSig{RawRS: b64u.EncodeToString(raw), Blob: b64u.EncodeToString(SignatureBlob(raw))})
	}

	h := sha512.Sum512([]byte("commit message"))
	sid := sha256.Sum256([]byte("session"))
	data := []struct {
		name string
		d    []byte
	}{
		{"sshsig git", SSHSIGData("git", "sha512", h[:])},
		{"sshsig file", SSHSIGData("file", "sha256", sid[:])},
		{"userauth publickey", UserAuthData(sid[:], "git", false, keyBlob, nil)},
		{"userauth hostbound", UserAuthData(sid[:], "alice", true, keyBlob, hostBlob)},
		{"unknown", []byte("definitely not ssh")},
		{"pam sudo", PAMData(sid[:], PAMRequest{User: "alice", RequestingUser: "alice", Service: "sudo", Dir: "/home/alice",
			Command: []string{"sudo", "systemctl", "restart", "nginx"}, Host: "web1", Time: 1798467600}, keyBlob)},
		{"pam other service, no command", PAMData(sid[:], PAMRequest{User: "root", RequestingUser: "alice", Service: "su",
			Host: "web1", Time: 1798467600}, keyBlob)},
		{"pam truncated", PAMData(sid[:], PAMRequest{User: "alice", RequestingUser: "alice", Service: "sudo", Host: "web1"}, keyBlob)[:80]},
		{"truncated userauth", UserAuthData(sid[:], "git", false, keyBlob, nil)[:60]},
	}
	f := sshVectorFile{
		Description: "Silo v1 SSH encoding vectors. priv = SHA-256(\"silo test vector <label>\"). data/blob fields are base64url without padding.",
		Key:         key, HostKey: host, Signatures: sigs,
	}
	for _, d := range data {
		f.Data = append(f.Data, sshVectorData{Name: d.name, Data: b64u.EncodeToString(d.d), Expected: Classify(d.d)})
	}
	return json.MarshalIndent(f, "", "  ")
}

func CheckVectors(raw []byte) error {
	var f sshVectorFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return err
	}
	for _, k := range []sshVectorKey{f.Key, f.HostKey} {
		x963, _ := b64u.DecodeString(k.X963)
		blob := PublicKeyBlob(x963)
		if b64u.EncodeToString(blob) != k.Blob || Fingerprint(blob) != k.Fingerprint {
			return fmt.Errorf("key blob/fingerprint mismatch")
		}
	}
	for i, s := range f.Signatures {
		raw, _ := b64u.DecodeString(s.RawRS)
		if b64u.EncodeToString(SignatureBlob(raw)) != s.Blob {
			return fmt.Errorf("signature %d mismatch", i)
		}
	}
	for _, d := range f.Data {
		data, _ := b64u.DecodeString(d.Data)
		got, _ := json.Marshal(Classify(data))
		want, _ := json.Marshal(d.Expected)
		if !bytes.Equal(got, want) {
			return fmt.Errorf("%s: classify = %s, want %s", d.Name, got, want)
		}
	}
	return nil
}
