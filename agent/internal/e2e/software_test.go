package e2e

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/leros1337/silo/agent/internal/testphone"
	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/sshwire"
)

// TestSoftwareKeys: Ed25519 and P-384 software keys are listed with the
// software label, sign through the whole path, and forged signatures fail.
func TestSoftwareKeys(t *testing.T) {
	e := start(t, 10*time.Second, directPush, "")
	ed, err := e.phone.AddSoftwareKey("Legacy ed25519", msg.PolicyUserPresence, sshwire.KeyEd25519)
	if err != nil {
		t.Fatal(err)
	}
	p384, err := e.phone.AddSoftwareKey("Legacy p384", msg.PolicyPresence, sshwire.KeyECDSA384)
	if err != nil {
		t.Fatal(err)
	}
	e.pair()
	c, closeFn := e.client()
	defer closeFn()

	keys, err := c.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 3 || keys[0].Comment != "test key (silo: Test iPhone)" ||
		keys[1].Format != sshwire.KeyEd25519 || keys[1].Comment != "Legacy ed25519 (silo: Test iPhone, software key)" ||
		keys[2].Format != sshwire.KeyECDSA384 || keys[2].Comment != "Legacy p384 (silo: Test iPhone, software key)" {
		t.Fatalf("keys %+v", keys)
	}
	for _, k := range []*testphone.Key{ed, p384} {
		pub, err := ssh.ParsePublicKey(k.Blob())
		if err != nil {
			t.Fatal(err)
		}
		data := sshwire.UserAuthData(make([]byte, 32), "git", false, k.Blob(), nil)
		sig, err := c.Sign(pub, data)
		if err != nil {
			t.Fatalf("%s: %v", k.Name, err)
		}
		if sig.Format != pub.Type() || pub.Verify(data, sig) != nil {
			t.Fatalf("%s: signature does not verify (format %q)", k.Name, sig.Format)
		}
	}

	e.phone.Decide = func(msg.SignRequest) testphone.Decision { return testphone.BadSignature }
	pub, _ := ssh.ParsePublicKey(ed.Blob())
	if _, err := c.Sign(pub, []byte("forged")); err == nil {
		t.Fatal("forged software-key signature accepted")
	}
	if e.d.Pending() != 0 {
		t.Fatal("pending left")
	}
}

// TestSSHKeygenWithSoftwareEd25519: real OpenSSH tooling signs and verifies
// through the agent with an Ed25519 software key.
func TestSSHKeygenWithSoftwareEd25519(t *testing.T) {
	skipOpenSSHOnWindows(t)
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen not on PATH")
	}
	if out, err := exec.Command("ssh", "-Q", "key").Output(); err != nil || !strings.Contains(string(out), sshwire.KeyEd25519+"\n") {
		t.Skip("local OpenSSH does not support ssh-ed25519")
	}
	e := start(t, 20*time.Second, directPush, "")
	ed, _ := e.phone.AddSoftwareKey("Legacy ed25519", msg.PolicyUserPresence, sshwire.KeyEd25519)
	e.pair()
	pub, _ := ssh.ParsePublicKey(ed.Blob())
	pubLine := string(ssh.MarshalAuthorizedKey(pub))
	dir := shortTempDir(t)
	pubFile, msgFile, signers := filepath.Join(dir, "ed.pub"), filepath.Join(dir, "m.txt"), filepath.Join(dir, "allowed")
	_ = os.WriteFile(pubFile, []byte(pubLine), 0o600)
	_ = os.WriteFile(msgFile, []byte("commit signed with a software key\n"), 0o600)
	_ = os.WriteFile(signers, []byte(`dev@example.com namespaces="git" `+pubLine), 0o600)

	sign := exec.Command(keygen, "-Y", "sign", "-n", "git", "-f", pubFile, msgFile)
	sign.Env = append(os.Environ(), "SSH_AUTH_SOCK="+e.sock)
	if out, err := sign.CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen -Y sign: %v\n%s", err, out)
	}
	in, _ := os.Open(msgFile)
	defer in.Close()
	verify := exec.Command(keygen, "-Y", "verify", "-f", signers, "-I", "dev@example.com", "-n", "git", "-s", msgFile+".sig")
	verify.Stdin = in
	out, err := verify.CombinedOutput()
	if err != nil {
		t.Fatalf("ssh-keygen -Y verify: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "ED25519") {
		t.Fatalf("unexpected verify output: %s", out)
	}
}
