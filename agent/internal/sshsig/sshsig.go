// Package sshsig makes OpenSSH "SSHSIG" signatures (what `ssh-keygen -Y sign`
// writes, and what git verifies for SSH-signed commits) with a key held by an
// SSH agent. See PROTOCOL.sshsig in the OpenSSH sources.
package sshsig

import (
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/leros1337/silo/proto/go/sshwire"
)

const (
	magic   = "SSHSIG"
	version = 1
	hashAlg = "sha512"
	begin   = "-----BEGIN SSH SIGNATURE-----"
	end     = "-----END SSH SIGNATURE-----"
	width   = 70 // ssh-keygen wraps the base64 at 70 columns
)

// Sign hashes msg, has the agent sign it for namespace with pub, and returns
// the armored signature ssh-keygen would write to <file>.sig.
func Sign(ag agent.ExtendedAgent, pub ssh.PublicKey, namespace string, msg io.Reader) ([]byte, error) {
	if namespace == "" {
		return nil, errors.New("sshsig: empty namespace")
	}
	h := sha512.New()
	if _, err := io.Copy(h, msg); err != nil {
		return nil, err
	}
	data := sshwire.SSHSIGData(namespace, hashAlg, h.Sum(nil))
	var flags agent.SignatureFlags
	if pub.Type() == ssh.KeyAlgoRSA {
		flags = agent.SignatureFlagRsaSha512 // ssh-keygen refuses ssh-rsa (SHA-1) signatures
	}
	sig, err := ag.SignWithFlags(pub, data, flags)
	if err != nil {
		return nil, err
	}
	return Armor(pub, namespace, sig), nil
}

// Armor wraps an agent signature over SSHSIGData into the armored blob.
func Armor(pub ssh.PublicKey, namespace string, sig *ssh.Signature) []byte {
	b := []byte(magic)
	b = binary.BigEndian.AppendUint32(b, version)
	b = appendString(b, pub.Marshal())
	b = appendString(b, []byte(namespace))
	b = appendString(b, nil) // reserved
	b = appendString(b, []byte(hashAlg))
	b = appendString(b, ssh.Marshal(sig))

	enc := base64.StdEncoding.EncodeToString(b)
	var out strings.Builder
	out.WriteString(begin + "\n")
	for len(enc) > width {
		out.WriteString(enc[:width] + "\n")
		enc = enc[width:]
	}
	fmt.Fprintf(&out, "%s\n%s\n", enc, end)
	return []byte(out.String())
}

func appendString(b, s []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
	return append(b, s...)
}
