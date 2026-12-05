package sshwire

import (
	"crypto/mldsa"
	"errors"
	"fmt"
)

// ssh-mldsa-87 (PROTOCOL.md §8.1, draft-sfluhrer-ssh-mldsa).
const (
	MLDSA87Algorithm     = "ssh-mldsa-87"
	MLDSA87PublicKeySize = mldsa.MLDSA87PublicKeySize // 2592
	MLDSA87SignatureSize = mldsa.MLDSA87SignatureSize // 4627
)

// MLDSA87Warning is the compatibility note shown next to ML-DSA-87 keys.
const MLDSA87Warning = "ssh-mldsa-87 is post-quantum but not accepted by stock OpenSSH (10.x) or GitHub/GitLab/Bitbucket; " +
	"it works only with clients and servers that implement draft-sfluhrer-ssh-mldsa. Keep a P-256 key for everyday use."

// KeyType returns the algorithm name at the start of a public key blob.
func KeyType(blob []byte) (string, error) {
	r := reader{blob}
	alg, ok := r.string()
	if !ok || len(alg) == 0 {
		return "", ErrFormat
	}
	return string(alg), nil
}

// MLDSA87PublicKeyBlob encodes a FIPS 204 ML-DSA-87 public key.
func MLDSA87PublicKeyBlob(pk []byte) []byte {
	var b []byte
	b = appendString(b, []byte(MLDSA87Algorithm))
	return appendString(b, pk)
}

// ParseMLDSA87PublicKeyBlob returns the 2592-byte public key.
func ParseMLDSA87PublicKeyBlob(blob []byte) ([]byte, error) {
	r := reader{blob}
	alg, ok1 := r.string()
	pk, ok2 := r.string()
	if !ok1 || !ok2 || len(r.b) != 0 || string(alg) != MLDSA87Algorithm || len(pk) != MLDSA87PublicKeySize {
		return nil, ErrFormat
	}
	return pk, nil
}

// MLDSA87SignatureBlob encodes a raw 4627-byte ML-DSA-87 signature.
func MLDSA87SignatureBlob(sig []byte) []byte {
	var b []byte
	b = appendString(b, []byte(MLDSA87Algorithm))
	return appendString(b, sig)
}

// ValidateKeyBlob checks a supported SSH public key blob and returns its type.
func ValidateKeyBlob(blob []byte) (string, error) {
	t, err := KeyType(blob)
	if err != nil {
		return "", err
	}
	switch t {
	case KeyAlgorithm:
		_, err = ParsePublicKeyBlob(blob)
	case KeyEd25519, KeyECDSA384, KeyECDSA521:
		_, err = parseSoftwareKey(blob)
	case MLDSA87Algorithm:
		var pk []byte
		if pk, err = ParseMLDSA87PublicKeyBlob(blob); err == nil {
			_, err = mldsa.NewPublicKey(mldsa.MLDSA87(), pk)
		}
	default:
		err = fmt.Errorf("sshwire: unsupported key type %q", t)
	}
	if err != nil {
		return "", err
	}
	return t, nil
}

// verifyMLDSA87 checks a pure ML-DSA-87 signature (empty context) over data.
func verifyMLDSA87(keyBlob, data, sigBlob []byte) error {
	pkBytes, err := ParseMLDSA87PublicKeyBlob(keyBlob)
	if err != nil {
		return err
	}
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA87(), pkBytes)
	if err != nil {
		return err
	}
	r := reader{sigBlob}
	alg, ok1 := r.string()
	sig, ok2 := r.string()
	if !ok1 || !ok2 || len(r.b) != 0 || string(alg) != MLDSA87Algorithm || len(sig) != MLDSA87SignatureSize {
		return ErrFormat
	}
	if err := mldsa.Verify(pk, data, sig, nil); err != nil {
		return errors.New("sshwire: signature does not verify")
	}
	return nil
}
