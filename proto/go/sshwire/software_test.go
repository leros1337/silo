package sshwire

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"
)

type softKey struct {
	typ    string
	signer crypto.Signer
}

func softKeys(t *testing.T) []softKey {
	t.Helper()
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p521, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	return []softKey{
		{KeyEd25519, ed},
		{KeyAlgorithm, p256},
		{KeyECDSA384, p384},
		{KeyECDSA521, p521},
	}
}

func TestSoftwareKeyBlobsAndSignatures(t *testing.T) {
	keys := softKeys(t)
	for i, k := range keys {
		t.Run(k.typ, func(t *testing.T) {
			blob, err := PublicKeyBlobFor(k.signer.Public())
			if err != nil {
				t.Fatal(err)
			}
			want, _ := ssh.NewPublicKey(k.signer.Public())
			if !bytes.Equal(blob, want.Marshal()) || Fingerprint(blob) != ssh.FingerprintSHA256(want) {
				t.Fatal("blob / fingerprint differ from x/crypto/ssh")
			}
			if typ, err := KeyType(blob); err != nil || typ != k.typ {
				t.Fatalf("KeyType %q %v", typ, err)
			}
			if typ, err := ValidateKeyBlob(blob); err != nil || typ != k.typ {
				t.Fatalf("ValidateKeyBlob %q %v", typ, err)
			}

			data := []byte("software key data")
			sig, err := SignBlob(k.signer, data)
			if err != nil {
				t.Fatal(err)
			}
			if err := VerifySignatureBlob(blob, data, sig); err != nil {
				t.Fatalf("verify: %v", err)
			}
			// Cross-check with x/crypto/ssh.
			var s ssh.Signature
			if err := ssh.Unmarshal(sig, &s); err != nil || s.Format != k.typ || want.Verify(data, &s) != nil {
				t.Fatalf("x/crypto rejects our signature: %v format=%q", err, s.Format)
			}
			if VerifySignatureBlob(blob, []byte("other"), sig) == nil {
				t.Fatal("wrong data verified")
			}
			tampered := bytes.Clone(sig)
			tampered[len(tampered)-5] ^= 1
			if VerifySignatureBlob(blob, data, tampered) == nil {
				t.Fatal("tampered signature verified")
			}
			// A signature by a key of another type never verifies.
			other := keys[(i+1)%len(keys)]
			osig, _ := SignBlob(other.signer, data)
			if VerifySignatureBlob(blob, data, osig) == nil {
				t.Fatal("signature of another key type verified")
			}
			if VerifySignatureBlob(blob, data, append(bytes.Clone(sig), 0)) == nil {
				t.Fatal("trailing bytes accepted")
			}

			// userauth: the algorithm string is the key type, and Classify
			// treats the blob opaquely.
			sid := sha256.Sum256([]byte("s"))
			ua := UserAuthData(sid[:], "git", true, blob, blob)
			c := Classify(ua)
			if c.Kind != KindUserAuth || c.User != "git" || !bytes.Equal(c.Key, blob) || !c.HostBound {
				t.Fatalf("classify %+v", c.Kind)
			}
			if !bytes.Contains(ua, append([]byte{0, 0, 0, byte(len(k.typ))}, k.typ...)) {
				t.Fatal("userauth algorithm string must equal the key type")
			}
			h := sha512.Sum512([]byte("m"))
			git := SSHSIGData("git", "sha512", h[:])
			gsig, _ := SignBlob(k.signer, git)
			if VerifySignatureBlob(blob, git, gsig) != nil {
				t.Fatal("sshsig signature")
			}
		})
	}
}

func TestUnsupportedKeyTypesRejected(t *testing.T) {
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := ssh.NewPublicKey(&rk.PublicKey)
	if _, err := ValidateKeyBlob(pub.Marshal()); err == nil {
		t.Fatal("RSA must be rejected")
	}
	signer, _ := ssh.NewSignerFromKey(rk)
	sig, _ := signer.Sign(rand.Reader, []byte("x"))
	if VerifySignatureBlob(pub.Marshal(), []byte("x"), ssh.Marshal(sig)) == nil {
		t.Fatal("RSA signature accepted")
	}
	if _, err := PublicKeyBlobFor(&rk.PublicKey); err == nil {
		t.Fatal("RSA blob produced")
	}
	// Malformed ed25519 blob (31-byte key).
	bad := appendString(appendString(nil, []byte(KeyEd25519)), make([]byte, 31))
	if _, err := ValidateKeyBlob(bad); err == nil {
		t.Fatal("short ed25519 key accepted")
	}
}

// TestSoftwareVectors checks proto/vectors/software_keys.json.
// Regenerate (needs ssh-keygen) with: SILO_WRITE_VECTORS=1 go test ./sshwire -run SoftwareVectors
func TestSoftwareVectors(t *testing.T) {
	path := filepath.Join("..", "..", "vectors", "software_keys.json")
	if os.Getenv("SILO_WRITE_VECTORS") == "1" {
		keygen, err := exec.LookPath("ssh-keygen")
		if err != nil {
			t.Fatal("regenerating needs ssh-keygen")
		}
		raw, err := GenerateSoftwareVectors(keygen)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read vectors: %v (generate with SILO_WRITE_VECTORS=1)", err)
	}
	if err := CheckSoftwareVectors(raw); err != nil {
		t.Fatal(err)
	}
}

// TestOpenSSHSwiftVectors parses OpenSSH private keys exported by the iOS
// app (proto/vectors/openssh_swift.json) with x/crypto/ssh.
func TestOpenSSHSwiftVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "openssh_swift.json"))
	if errors.Is(err, fs.ErrNotExist) {
		t.Skip("openssh_swift.json not present (written by the iOS tests)")
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckOpenSSHSwiftVectors(raw); err != nil {
		t.Fatal(err)
	}
}

func TestSoftwareVectorCheckerCatchesBadFiles(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "software_keys.json"))
	if err != nil {
		t.Skip("vectors not generated yet")
	}
	var f softwareVectorFile
	_ = json.Unmarshal(raw, &f)
	// Wrong blob for an OpenSSH file.
	g := f
	g.OpenSSH = append([]OpenSSHKeyVector(nil), f.OpenSSH...)
	g.OpenSSH[0].Blob = f.OpenSSH[1].Blob
	if checkSoftwareVectorFile(g) == nil {
		t.Fatal("blob mismatch passed")
	}
	// Wrong passphrase.
	g.OpenSSH = append([]OpenSSHKeyVector(nil), f.OpenSSH...)
	g.OpenSSH[2].Passphrase = "wrong"
	if checkSoftwareVectorFile(g) == nil {
		t.Fatal("wrong passphrase passed")
	}
	// Corrupt signature.
	h := f
	h.Keys = append([]softwareKeyVector(nil), f.Keys...)
	h.Keys[3].Signatures = append([]softwareSig(nil), f.Keys[3].Signatures...)
	h.Keys[3].Signatures[0].SigBlob = f.Keys[3].Signatures[1].SigBlob
	if checkSoftwareVectorFile(h) == nil {
		t.Fatal("swapped signature passed")
	}
}
