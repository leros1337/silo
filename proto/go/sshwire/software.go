package sshwire

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"
)

// Software key types (PROTOCOL.md §8.2). P-256 software keys use
// KeyAlgorithm, the same encoding as Secure Enclave keys.
const (
	KeyEd25519  = "ssh-ed25519"
	KeyECDSA384 = "ecdsa-sha2-nistp384"
	KeyECDSA521 = "ecdsa-sha2-nistp521"
)

// isSoftwareType: types verified through golang.org/x/crypto/ssh.
func isSoftwareType(t string) bool {
	return t == KeyEd25519 || t == KeyECDSA384 || t == KeyECDSA521
}

// parseSoftwareKey parses an ssh-ed25519 / ecdsa-sha2-nistp384/521 blob and
// checks that it is exactly that type.
func parseSoftwareKey(blob []byte) (ssh.PublicKey, error) {
	t, err := KeyType(blob)
	if err != nil {
		return nil, err
	}
	if !isSoftwareType(t) {
		return nil, fmt.Errorf("sshwire: unsupported key type %q", t)
	}
	pub, err := ssh.ParsePublicKey(blob)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFormat, err)
	}
	if pub.Type() != t {
		return nil, ErrFormat
	}
	return pub, nil
}

// verifySoftware checks a signature blob for a software key. The signature
// format must equal the key type (no algorithm negotiation for these types).
func verifySoftware(keyBlob, data, sigBlob []byte) error {
	pub, err := parseSoftwareKey(keyBlob)
	if err != nil {
		return err
	}
	var sig ssh.Signature
	if err := ssh.Unmarshal(sigBlob, &sig); err != nil || len(sig.Rest) != 0 {
		return ErrFormat
	}
	if sig.Format != pub.Type() {
		return ErrFormat
	}
	if err := pub.Verify(data, &sig); err != nil {
		return errors.New("sshwire: signature does not verify")
	}
	return nil
}

// PublicKeyBlobFor encodes an Ed25519 or ECDSA (P-256/384/521) public key.
func PublicKeyBlobFor(pub crypto.PublicKey) ([]byte, error) {
	switch pub.(type) {
	case ed25519.PublicKey, *ecdsa.PublicKey:
	default:
		return nil, fmt.Errorf("sshwire: unsupported public key %T", pub)
	}
	p, err := ssh.NewPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return p.Marshal(), nil
}

// SignBlob signs data with an Ed25519 or ECDSA key and returns the SSH
// signature blob (ECDSA hashes by curve: SHA-256/384/512).
func SignBlob(signer crypto.Signer, data []byte) ([]byte, error) {
	if _, err := PublicKeyBlobFor(signer.Public()); err != nil {
		return nil, err
	}
	s, err := ssh.NewSignerFromSigner(signer)
	if err != nil {
		return nil, err
	}
	sig, err := s.Sign(rand.Reader, data)
	if err != nil {
		return nil, err
	}
	return ssh.Marshal(sig), nil
}
