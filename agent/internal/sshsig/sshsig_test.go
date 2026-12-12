package sshsig

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func keyring(t *testing.T, priv any) (agent.ExtendedAgent, ssh.PublicKey) {
	t.Helper()
	ring := agent.NewKeyring().(agent.ExtendedAgent)
	if err := ring.Add(agent.AddedKey{PrivateKey: priv}); err != nil {
		t.Fatal(err)
	}
	keys, err := ring.List()
	if err != nil || len(keys) != 1 {
		t.Fatalf("list: %v %d", err, len(keys))
	}
	pub, err := ssh.ParsePublicKey(keys[0].Blob)
	if err != nil {
		t.Fatal(err)
	}
	return ring, pub
}

func TestArmorShape(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	ag, pub := keyring(t, priv)
	sig, err := Sign(ag, pub, "git", strings.NewReader("tree abc\n"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(sig)
	if !strings.HasPrefix(s, "-----BEGIN SSH SIGNATURE-----\n") || !strings.HasSuffix(s, "\n-----END SSH SIGNATURE-----\n") {
		t.Fatalf("armor:\n%s", s)
	}
	for _, l := range strings.Split(strings.TrimSpace(s), "\n") {
		if len(l) > 70 {
			t.Fatalf("line longer than 70: %q", l)
		}
	}
}

func TestEmptyNamespaceRefused(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	ag, pub := keyring(t, priv)
	if _, err := Sign(ag, pub, "", strings.NewReader("x")); err == nil {
		t.Fatal("empty namespace accepted")
	}
}

// ssh-keygen must accept what Sign produces, for every key type the phone
// or a test may hold.
func TestVerifiesWithSSHKeygen(t *testing.T) {
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen not installed")
	}
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rs, _ := rsa.GenerateKey(rand.Reader, 2048)
	for name, priv := range map[string]any{"ed25519": ed, "ecdsa-p256": ec, "rsa": rs} {
		t.Run(name, func(t *testing.T) {
			ag, pub := keyring(t, priv)
			msg := []byte("tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor A <a@b> 1 +0000\n\nmsg\n")
			sig, err := Sign(ag, pub, "git", bytes.NewReader(msg))
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			sigPath := filepath.Join(dir, "msg.sig")
			signers := filepath.Join(dir, "allowed")
			if err := os.WriteFile(sigPath, sig, 0o600); err != nil {
				t.Fatal(err)
			}
			line := "me@example.com " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))) + "\n"
			if err := os.WriteFile(signers, []byte(line), 0o600); err != nil {
				t.Fatal(err)
			}
			msgPath := filepath.Join(dir, "msg")
			if err := os.WriteFile(msgPath, msg, 0o600); err != nil {
				t.Fatal(err)
			}
			if out, err := keygenVerify(t, keygen, msgPath, signers, sigPath, "git"); err != nil {
				t.Fatalf("ssh-keygen -Y verify: %v\n%s", err, out)
			}
			// A different namespace must not verify.
			if _, err := keygenVerify(t, keygen, msgPath, signers, sigPath, "file"); err == nil {
				t.Fatal("verified under another namespace")
			}
		})
	}
}

// keygenVerify runs ssh-keygen -Y verify with the message file as stdin:
// Windows' ssh-keygen never sees EOF on a Go pipe and hangs, so no
// bytes.Reader here, and a timeout in case it hangs anyway.
func keygenVerify(t *testing.T, keygen, msgPath, signers, sigPath, namespace string) ([]byte, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	in, err := os.Open(msgPath)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	cmd := exec.CommandContext(ctx, keygen, "-Y", "verify", "-f", signers, "-I", "me@example.com", "-n", namespace, "-s", sigPath)
	cmd.Stdin = in
	return cmd.CombinedOutput()
}
