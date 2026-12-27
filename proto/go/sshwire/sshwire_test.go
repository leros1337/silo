package sshwire

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"golang.org/x/crypto/ssh"
)

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestPublicKeyBlobMatchesXCryptoSSH(t *testing.T) {
	k := newKey(t)
	x963, _ := k.PublicKey.Bytes()
	blob := PublicKeyBlob(x963)

	want, err := ssh.NewPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(blob, want.Marshal()) {
		t.Fatal("blob differs from x/crypto/ssh encoding")
	}
	got, err := ParsePublicKeyBlob(blob)
	if err != nil || !bytes.Equal(got, x963) {
		t.Fatalf("parse: %v", err)
	}
	if Fingerprint(blob) != ssh.FingerprintSHA256(want) {
		t.Fatalf("fingerprint %s != %s", Fingerprint(blob), ssh.FingerprintSHA256(want))
	}
}

func TestSignatureBlobVerifiesWithXCryptoSSH(t *testing.T) {
	k := newKey(t)
	data := []byte("data to sign")
	h := sha256.Sum256(data)
	r, s, err := ecdsa.Sign(rand.Reader, k, h[:])
	if err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, 64)
	r.FillBytes(raw[:32])
	s.FillBytes(raw[32:])

	sigBlob := SignatureBlob(raw)
	pub, _ := ssh.NewPublicKey(&k.PublicKey)
	sig := new(ssh.Signature)
	if err := ssh.Unmarshal(sigBlob, sig); err != nil {
		t.Fatal(err)
	}
	if err := pub.Verify(data, sig); err != nil {
		t.Fatalf("verify: %v", err)
	}
	x963, _ := k.PublicKey.Bytes()
	if err := VerifySignatureBlob(PublicKeyBlob(x963), data, sigBlob); err != nil {
		t.Fatalf("VerifySignatureBlob: %v", err)
	}
	if err := VerifySignatureBlob(PublicKeyBlob(x963), []byte("other"), sigBlob); err == nil {
		t.Fatal("expected verify failure on other data")
	}
}

func TestMpintEncoding(t *testing.T) {
	cases := []struct {
		in   []byte
		want []byte
	}{
		{[]byte{0x00, 0x00, 0x7f}, []byte{0x7f}},
		{[]byte{0x80, 0x01}, []byte{0x00, 0x80, 0x01}},
		{[]byte{0x00}, []byte{}},
	}
	for _, c := range cases {
		got := mpint(c.in)
		if !bytes.Equal(got, c.want) {
			t.Fatalf("mpint(%x) = %x, want %x", c.in, got, c.want)
		}
		if new(big.Int).SetBytes(c.in).Sign() != 0 && c.want[0] == 0 && len(c.want) > 1 && c.want[1] < 0x80 {
			t.Fatal("non-minimal")
		}
	}
}

func TestClassifySSHSIG(t *testing.T) {
	msg := []byte("tree abc\nauthor me\n\ncommit msg\n")
	h := sha512.Sum512(msg)
	data := SSHSIGData("git", "sha512", h[:])

	c := Classify(data)
	if c.Kind != KindSSHSIG || c.Namespace != "git" || c.HashAlgorithm != "sha512" {
		t.Fatalf("got %+v", c)
	}
}

func TestClassifyUserAuth(t *testing.T) {
	k := newKey(t)
	x963, _ := k.PublicKey.Bytes()
	blob := PublicKeyBlob(x963)
	hostKey := newKey(t)
	hx963, _ := hostKey.PublicKey.Bytes()
	hostBlob := PublicKeyBlob(hx963)

	plain := UserAuthData([]byte("session-id-32-bytes-session-id!!"), "git", false, blob, nil)
	c := Classify(plain)
	if c.Kind != KindUserAuth || c.User != "git" || c.HostBound || !bytes.Equal(c.Key, blob) {
		t.Fatalf("plain: %+v", c)
	}

	bound := UserAuthData([]byte("sid"), "alice", true, blob, hostBlob)
	c = Classify(bound)
	if c.Kind != KindUserAuth || c.User != "alice" || !c.HostBound || !bytes.Equal(c.HostKey, hostBlob) {
		t.Fatalf("hostbound: %+v", c)
	}
}

func TestClassifyUnknownAndTruncated(t *testing.T) {
	for _, d := range [][]byte{nil, []byte("hello"), []byte("SSHSIG"), {0, 0, 0, 3, 'a', 'b', 'c', 50}} {
		if c := Classify(d); c.Kind != KindUnknown {
			t.Fatalf("%q classified as %v", d, c.Kind)
		}
	}
}

// TestVectors checks (and with SILO_WRITE_VECTORS=1 regenerates) proto/vectors/ssh.json.
func TestVectors(t *testing.T) {
	path := filepath.Join("..", "..", "..", "proto", "vectors", "ssh.json")
	if os.Getenv("SILO_WRITE_VECTORS") == "1" {
		raw, err := GenerateVectors()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckVectors(raw); err != nil {
		t.Fatal(err)
	}
}

func TestClassifyPAM(t *testing.T) {
	k := newKey(t)
	x963, _ := k.PublicKey.Bytes()
	blob := PublicKeyBlob(x963)
	base := PAMRequest{User: "alice", RequestingUser: "alice", Service: "sudo", Dir: "/home/alice",
		Command: []string{"sudo", "systemctl", "restart", "nginx"}, Host: "web1", Time: 1798467600}
	cookie := bytes.Repeat([]byte{7}, 32)

	c := Classify(PAMData(cookie, base, blob))
	if c.Kind != KindPAM || !bytes.Equal(c.Key, blob) || c.PAM == nil || !reflect.DeepEqual(*c.PAM, base) {
		t.Fatalf("got %+v", c)
	}
	// The module couldn't read the command: an empty string, without a count.
	none := base
	none.Command = nil
	if c := Classify(PAMData(cookie, none, blob)); c.Kind != KindPAM || c.PAM.Command != nil {
		t.Fatalf("no command: %+v", c)
	}

	good := PAMData(cookie, base, blob)
	inner := pamRequestData(cookie, base)
	badVersion := append([]byte(nil), inner...)
	badVersion[3] = 102
	badCount := bytes.Replace(good, append([]byte{0, 0, 0, 4}, appendString(nil, []byte("sudo"))...),
		append([]byte{0, 0, 0, 5}, appendString(nil, []byte("sudo"))...), 1)
	hugeCount := bytes.Replace(good, append([]byte{0, 0, 0, 4}, appendString(nil, []byte("sudo"))...),
		append([]byte{255, 255, 255, 255}, appendString(nil, []byte("sudo"))...), 1)
	notUTF8 := base
	notUTF8.Host = "web\xff"
	for name, d := range map[string][]byte{
		"trailing bytes":       append(append([]byte(nil), good...), 0),
		"truncated":            good[:len(good)-1],
		"inner trailing bytes": pamUserAuthData(append(append([]byte(nil), inner...), 0), "alice", blob),
		"another version":      pamUserAuthData(badVersion, "alice", blob),
		"another outer user":   pamUserAuthData(inner, "mallory", blob),
		"wrong argument count": badCount,
		"huge argument count":  hugeCount,
		"short cookie":         PAMData(cookie[:15], base, blob),
		"host is not UTF-8":    PAMData(cookie, notUTF8, blob),
		"inner data alone":     inner,
	} {
		if c := Classify(d); c.Kind != KindUnknown {
			t.Errorf("%s: %+v", name, c)
		}
	}
	if bytes.Equal(badCount, good) || bytes.Equal(hugeCount, good) {
		t.Fatal("the count wasn't changed")
	}
}
