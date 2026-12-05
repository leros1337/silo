package sshwire

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/json"
	"fmt"
)

// Vectors for proto/vectors/mldsa.json. Binary fields are unpadded base64url.

type mldsaVectorKey struct {
	Seed        string `json:"seed"`
	PK          string `json:"pk"`
	Blob        string `json:"blob"`
	Fingerprint string `json:"fingerprint"`
}

type mldsaVectorSig struct {
	Name     string         `json:"name"`
	Data     string         `json:"data"`
	SigBlob  string         `json:"sig_blob"`
	Expected Classification `json:"expected"`
}

type mldsaVectorNeg struct {
	Name    string `json:"name"`
	KeyBlob string `json:"key_blob"`
	Data    string `json:"data"`
	SigBlob string `json:"sig_blob"`
	Reason  string `json:"reason"`
}

type mldsaVectorFile struct {
	Description   string           `json:"description"`
	Algorithm     string           `json:"algorithm"`
	PublicKeySize int              `json:"public_key_size"`
	SignatureSize int              `json:"signature_size"`
	Key           mldsaVectorKey   `json:"key"`
	Signatures    []mldsaVectorSig `json:"signatures"`
	Negative      []mldsaVectorNeg `json:"negative"`
}

func mldsaVectorSeed() []byte {
	s := sha256.Sum256([]byte("silo test vector mldsa87 key"))
	return s[:]
}

// GenerateMLDSAVectors builds mldsa.json. Signatures use the deterministic
// variant so the file is stable; verifiers must not rely on that.
func GenerateMLDSAVectors() ([]byte, error) {
	seed := mldsaVectorSeed()
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
	if err != nil {
		return nil, err
	}
	pk := sk.PublicKey().Bytes()
	blob := MLDSA87PublicKeyBlob(pk)
	f := mldsaVectorFile{
		Description: "Silo ssh-mldsa-87 vectors (PROTOCOL.md §8.1). seed = SHA-256(\"silo test vector mldsa87 key\"), " +
			"private key = ML-DSA-87 KeyGen(seed). Signatures are pure ML-DSA-87 over data, empty context; they were made " +
			"deterministically but verifiers must accept any valid (hedged) signature. Every negative case must be rejected.",
		Algorithm: MLDSA87Algorithm, PublicKeySize: MLDSA87PublicKeySize, SignatureSize: MLDSA87SignatureSize,
		Key: mldsaVectorKey{Seed: b64u.EncodeToString(seed), PK: b64u.EncodeToString(pk),
			Blob: b64u.EncodeToString(blob), Fingerprint: Fingerprint(blob)},
	}
	h := sha512.Sum512([]byte("tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\npost-quantum commit\n"))
	sid := sha256.Sum256([]byte("session"))
	cases := []struct {
		name string
		data []byte
	}{
		{"sshsig git", SSHSIGData("git", "sha512", h[:])},
		{"userauth publickey with ml-dsa key", UserAuthData(sid[:], "git", false, blob, nil)},
	}
	var firstSig, firstData []byte
	for _, c := range cases {
		sig, err := sk.SignDeterministic(c.data, nil)
		if err != nil {
			return nil, err
		}
		sb := MLDSA87SignatureBlob(sig)
		if firstSig == nil {
			firstSig, firstData = sb, c.data
		}
		f.Signatures = append(f.Signatures, mldsaVectorSig{Name: c.name, Data: b64u.EncodeToString(c.data),
			SigBlob: b64u.EncodeToString(sb), Expected: Classify(c.data)})
	}
	tampered := bytes.Clone(firstSig)
	tampered[len(tampered)/2] ^= 0x01
	f.Negative = []mldsaVectorNeg{
		{Name: "tampered signature", KeyBlob: b64u.EncodeToString(blob), Data: b64u.EncodeToString(firstData),
			SigBlob: b64u.EncodeToString(tampered), Reason: "one bit of the signature flipped"},
		{Name: "wrong-length public key", KeyBlob: b64u.EncodeToString(MLDSA87PublicKeyBlob(pk[:len(pk)-1])),
			Data: b64u.EncodeToString(firstData), SigBlob: b64u.EncodeToString(firstSig),
			Reason: "pk is 2591 bytes; the blob must be rejected before verifying"},
	}
	return json.MarshalIndent(f, "", "  ")
}

// CheckMLDSAVectors verifies mldsa.json against this implementation.
func CheckMLDSAVectors(raw []byte) error {
	var f mldsaVectorFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return err
	}
	if f.Algorithm != MLDSA87Algorithm || f.PublicKeySize != MLDSA87PublicKeySize || f.SignatureSize != MLDSA87SignatureSize {
		return fmt.Errorf("mldsa vectors: header mismatch")
	}
	seed, err := b64u.DecodeString(f.Key.Seed)
	if err != nil {
		return err
	}
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
	if err != nil {
		return err
	}
	pk := sk.PublicKey().Bytes()
	blob := MLDSA87PublicKeyBlob(pk)
	if b64u.EncodeToString(pk) != f.Key.PK || b64u.EncodeToString(blob) != f.Key.Blob || Fingerprint(blob) != f.Key.Fingerprint {
		return fmt.Errorf("mldsa vectors: derived key / blob / fingerprint mismatch")
	}
	if len(f.Signatures) == 0 || len(f.Negative) == 0 {
		return fmt.Errorf("mldsa vectors: missing cases")
	}
	for _, s := range f.Signatures {
		data, err1 := b64u.DecodeString(s.Data)
		sig, err2 := b64u.DecodeString(s.SigBlob)
		if err1 != nil || err2 != nil {
			return fmt.Errorf("%s: bad base64", s.Name)
		}
		if err := VerifySignatureBlob(blob, data, sig); err != nil {
			return fmt.Errorf("%s: %w", s.Name, err)
		}
		got, _ := json.Marshal(Classify(data))
		want, _ := json.Marshal(s.Expected)
		if !bytes.Equal(got, want) {
			return fmt.Errorf("%s: classify mismatch", s.Name)
		}
	}
	for _, n := range f.Negative {
		kb, err1 := b64u.DecodeString(n.KeyBlob)
		data, err2 := b64u.DecodeString(n.Data)
		sig, err3 := b64u.DecodeString(n.SigBlob)
		if err1 != nil || err2 != nil || err3 != nil {
			return fmt.Errorf("%s: bad base64", n.Name)
		}
		if VerifySignatureBlob(kb, data, sig) == nil {
			return fmt.Errorf("%s: negative case verified", n.Name)
		}
	}
	return nil
}
