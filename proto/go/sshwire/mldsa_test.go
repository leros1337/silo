package sshwire

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"
)

func mldsaKey(t *testing.T) *mldsa.PrivateKey {
	t.Helper()
	k, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestMLDSA87BlobRoundTrip(t *testing.T) {
	k := mldsaKey(t)
	pk := k.PublicKey().Bytes()
	blob := MLDSA87PublicKeyBlob(pk)
	if len(blob) != 4+len(MLDSA87Algorithm)+4+MLDSA87PublicKeySize {
		t.Fatalf("blob length %d", len(blob))
	}
	got, err := ParseMLDSA87PublicKeyBlob(blob)
	if err != nil || !bytes.Equal(got, pk) {
		t.Fatalf("parse: %v", err)
	}
	if alg, err := ValidateKeyBlob(blob); err != nil || alg != MLDSA87Algorithm {
		t.Fatalf("validate: %q %v", alg, err)
	}
	// Wrong-length pk and trailing bytes are rejected.
	for _, bad := range [][]byte{
		MLDSA87PublicKeyBlob(pk[:len(pk)-1]),
		append(bytes.Clone(blob), 0),
		PublicKeyBlob(make([]byte, 65))[:10],
	} {
		if _, err := ParseMLDSA87PublicKeyBlob(bad); err == nil {
			t.Fatal("bad blob accepted")
		}
		if _, err := ValidateKeyBlob(bad); err == nil {
			t.Fatal("bad blob validated")
		}
	}
}

func TestValidateKeyBlobECDSA(t *testing.T) {
	k := newKey(t)
	x963, _ := k.PublicKey.Bytes()
	if alg, err := ValidateKeyBlob(PublicKeyBlob(x963)); err != nil || alg != KeyAlgorithm {
		t.Fatalf("%q %v", alg, err)
	}
	if _, err := ValidateKeyBlob([]byte("junk")); err == nil {
		t.Fatal("junk accepted")
	}
}

func TestMLDSA87VerifyDispatch(t *testing.T) {
	k := mldsaKey(t)
	blob := MLDSA87PublicKeyBlob(k.PublicKey().Bytes())
	data := []byte("data to sign")
	sig, err := k.Sign(nil, data, nil) // pure, empty context, hedged
	if err != nil {
		t.Fatal(err)
	}
	sigBlob := MLDSA87SignatureBlob(sig)
	if err := VerifySignatureBlob(blob, data, sigBlob); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if err := VerifySignatureBlob(blob, []byte("other"), sigBlob); err == nil {
		t.Fatal("wrong data verified")
	}
	tampered := bytes.Clone(sigBlob)
	tampered[len(tampered)-100] ^= 1
	if err := VerifySignatureBlob(blob, data, tampered); err == nil {
		t.Fatal("tampered signature verified")
	}
	// A context-bound signature is not the pure scheme.
	ctxSig, _ := k.Sign(nil, data, &mldsa.Options{Context: "x"})
	if err := VerifySignatureBlob(blob, data, MLDSA87SignatureBlob(ctxSig)); err == nil {
		t.Fatal("non-empty context verified")
	}
	// Short signature, wrong algorithm name, and an ECDSA signature for an ML-DSA key.
	if err := VerifySignatureBlob(blob, data, MLDSA87SignatureBlob(sig[:100])); err == nil {
		t.Fatal("short signature verified")
	}
	ek := newKey(t)
	x963, _ := ek.PublicKey.Bytes()
	if err := VerifySignatureBlob(PublicKeyBlob(x963), data, sigBlob); err == nil {
		t.Fatal("ML-DSA signature verified against an ECDSA key")
	}
	if err := VerifySignatureBlob(blob, data, SignatureBlob(make([]byte, 64))); err == nil {
		t.Fatal("ECDSA-format signature verified against an ML-DSA key")
	}
}

func TestClassifyLargeUserAuth(t *testing.T) {
	k := mldsaKey(t)
	blob := MLDSA87PublicKeyBlob(k.PublicKey().Bytes())
	sid := sha256.Sum256([]byte("s"))
	hk := newKey(t)
	x963, _ := hk.PublicKey.Bytes()
	for _, hostBound := range []bool{false, true} {
		var host []byte
		if hostBound {
			host = PublicKeyBlob(x963)
		}
		data := UserAuthData(sid[:], "git", hostBound, blob, host)
		c := Classify(data)
		if c.Kind != KindUserAuth || c.User != "git" || !bytes.Equal(c.Key, blob) || c.HostBound != hostBound {
			t.Fatalf("classify (hostbound=%v): %+v", hostBound, c.Kind)
		}
		// The algorithm string inside the request names the key type.
		if !bytes.Contains(data, []byte(MLDSA87Algorithm)) || bytes.Contains(data, []byte(KeyAlgorithm)) != hostBound {
			t.Fatal("userauth algorithm string does not follow the key blob")
		}
	}
	h := sha512.Sum512([]byte("m"))
	if Classify(SSHSIGData("git", "sha512", h[:])).Kind != KindSSHSIG {
		t.Fatal("sshsig")
	}
}

// TestMLDSAVectors checks proto/vectors/mldsa.json.
// Regenerate with: SILO_WRITE_VECTORS=1 go test ./internal/sshwire -run MLDSAVectors
func TestMLDSAVectors(t *testing.T) {
	path := filepath.Join("..", "..", "..", "proto", "vectors", "mldsa.json")
	if os.Getenv("SILO_WRITE_VECTORS") == "1" {
		raw, err := GenerateMLDSAVectors()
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
	if err := CheckMLDSAVectors(raw); err != nil {
		t.Fatal(err)
	}
}

func TestMLDSAVectorCheckerCatchesBadFiles(t *testing.T) {
	raw, err := GenerateMLDSAVectors()
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckMLDSAVectors(raw); err != nil {
		t.Fatal(err)
	}
	// Corrupt a positive signature in the middle: the checker must notice.
	var f mldsaVectorFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	sig, _ := b64u.DecodeString(f.Signatures[0].SigBlob)
	sig[len(sig)/2] ^= 1
	f.Signatures[0].SigBlob = b64u.EncodeToString(sig)
	bad, _ := json.Marshal(f)
	if err := CheckMLDSAVectors(bad); err == nil {
		t.Fatal("corrupted vector file passed")
	}
}

// TestMLDSA87InteropWithXCryptoSSH cross-checks the encoding against
// golang.org/x/crypto/ssh, which implements the same draft.
func TestMLDSA87InteropWithXCryptoSSH(t *testing.T) {
	k := mldsaKey(t)
	blob := MLDSA87PublicKeyBlob(k.PublicKey().Bytes())
	pub, err := ssh.ParsePublicKey(blob)
	if err != nil {
		t.Fatalf("x/crypto cannot parse our blob: %v", err)
	}
	if pub.Type() != MLDSA87Algorithm || !bytes.Equal(pub.Marshal(), blob) {
		t.Fatalf("type %q", pub.Type())
	}
	data := []byte("interop")
	ours, _ := k.Sign(nil, data, nil)
	sig := new(ssh.Signature)
	if err := ssh.Unmarshal(MLDSA87SignatureBlob(ours), sig); err != nil {
		t.Fatal(err)
	}
	if err := pub.Verify(data, sig); err != nil {
		t.Fatalf("x/crypto rejects our signature: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatalf("x/crypto signer: %v", err)
	}
	theirs, err := signer.Sign(nil, data)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifySignatureBlob(blob, data, ssh.Marshal(theirs)); err != nil {
		t.Fatalf("we reject x/crypto signature: %v", err)
	}
}

// TestMLDSASwiftVectors checks proto/vectors/mldsa_swift.json: the same schema
// as mldsa.json, but with signatures made by CryptoKit (hedged ML-DSA-87).
func TestMLDSASwiftVectors(t *testing.T) {
	path := filepath.Join("..", "..", "..", "proto", "vectors", "mldsa_swift.json")
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		t.Skip("mldsa_swift.json not generated yet (SILO_WRITE_VECTORS=1 swift test in ios/SiloKit)")
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckMLDSAVectors(raw); err != nil {
		t.Fatal(err)
	}
}
