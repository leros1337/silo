package actions

import (
	"path/filepath"
	"runtime"

	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// hostKeyLine returns a fresh ed25519 host key in authorized_keys form.
func hostKeyLine(t *testing.T) (string, ssh.PublicKey) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk))), pk
}

// userKey returns a fresh P-256 SSH key (what a phone holds) and its blob.
func userKey(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := ssh.NewPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return k, pk.Marshal()
}

func sshAction(t *testing.T) Action {
	t.Helper()
	hk, _ := hostKeyLine(t)
	_, blob := userKey(t)
	return Action{
		Name: "prod-pull", Via: ViaSSH, Host: "prod", Hostname: "prod.example.com", Port: 22, User: "deploy",
		HostKey: hk, Argv: []string{"git", "-C", "/srv/app", "pull", "--ff-only"}, Key: blob, SSH: bin("ssh"),
	}
}

func gitAction(t *testing.T) Action {
	t.Helper()
	a := sshAction(t)
	a.Name, a.Via, a.Host, a.Hostname, a.User = "silo-pull", ViaGit, "github.com", "github.com", "git"
	a.Argv = []string{"git", "pull", "--ff-only"}
	a.Dir = "/Users/alice/silo"
	a.Git = bin("git")
	return a
}

// bin is an absolute path for a tool on this OS (it need not exist).
func bin(name string) string {
	if runtime.GOOS == "windows" {
		return filepath.Join(`C:\bin`, name+".exe")
	}
	return "/usr/bin/" + name
}
