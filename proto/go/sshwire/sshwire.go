// Package sshwire implements the SSH encodings Silo needs for
// ecdsa-sha2-nistp256 keys and classifies data handed to the agent for
// signing (PROTOCOL.md §7, §8).
package sshwire

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"math/big"
	"unicode/utf8"

	"github.com/leros1337/silo/proto/go/proto"
)

const (
	KeyAlgorithm = "ecdsa-sha2-nistp256"
	curveName    = "nistp256"
)

var ErrFormat = errors.New("sshwire: malformed data")

// ---- writing ----

func appendString(b, s []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
	return append(b, s...)
}

// mpint returns the minimal two's-complement big-endian encoding of a
// non-negative integer given as unsigned big-endian bytes.
func mpint(u []byte) []byte {
	u = bytes.TrimLeft(u, "\x00")
	if len(u) == 0 {
		return []byte{}
	}
	if u[0]&0x80 != 0 {
		return append([]byte{0}, u...)
	}
	return append([]byte(nil), u...)
}

// PublicKeyBlob encodes an uncompressed P-256 point as an SSH public key blob.
func PublicKeyBlob(x963 []byte) []byte {
	var b []byte
	b = appendString(b, []byte(KeyAlgorithm))
	b = appendString(b, []byte(curveName))
	return appendString(b, x963)
}

// SignatureBlob converts a raw r||s P-256 signature into an SSH signature blob.
func SignatureBlob(rawRS []byte) []byte {
	var inner []byte
	inner = appendString(inner, mpint(rawRS[:32]))
	inner = appendString(inner, mpint(rawRS[32:]))
	var b []byte
	b = appendString(b, []byte(KeyAlgorithm))
	return appendString(b, inner)
}

// Fingerprint returns the OpenSSH SHA256 fingerprint of a key blob.
func Fingerprint(blob []byte) string {
	sum := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// SSHSIGData builds the blob ssh-keygen -Y sign asks the agent to sign.
func SSHSIGData(namespace, hashAlg string, hash []byte) []byte {
	b := []byte("SSHSIG")
	b = appendString(b, []byte(namespace))
	b = appendString(b, nil)
	b = appendString(b, []byte(hashAlg))
	return appendString(b, hash)
}

// UserAuthData builds an SSH_MSG_USERAUTH_REQUEST signature payload.
func UserAuthData(sessionID []byte, user string, hostBound bool, keyBlob, hostKey []byte) []byte {
	var b []byte
	b = appendString(b, sessionID)
	b = append(b, msgUserAuthRequest)
	b = appendString(b, []byte(user))
	b = appendString(b, []byte("ssh-connection"))
	if hostBound {
		b = appendString(b, []byte(methodHostBound))
	} else {
		b = appendString(b, []byte(methodPublicKey))
	}
	b = append(b, 1)
	alg := KeyAlgorithm
	if t, err := KeyType(keyBlob); err == nil {
		alg = t // the algorithm name follows the key (ssh-mldsa-87 for ML-DSA)
	}
	b = appendString(b, []byte(alg))
	b = appendString(b, keyBlob)
	if hostBound {
		b = appendString(b, hostKey)
	}
	return b
}

// ---- reading ----

type reader struct{ b []byte }

func (r *reader) string() ([]byte, bool) {
	if len(r.b) < 4 {
		return nil, false
	}
	n := binary.BigEndian.Uint32(r.b)
	if uint64(len(r.b)-4) < uint64(n) {
		return nil, false
	}
	s := r.b[4 : 4+n]
	r.b = r.b[4+n:]
	return s, true
}

func (r *reader) uint32() (uint32, bool) {
	if len(r.b) < 4 {
		return 0, false
	}
	n := binary.BigEndian.Uint32(r.b)
	r.b = r.b[4:]
	return n, true
}

func (r *reader) byte() (byte, bool) {
	if len(r.b) < 1 {
		return 0, false
	}
	c := r.b[0]
	r.b = r.b[1:]
	return c, true
}

// ParsePublicKeyBlob extracts the x963 point from an ecdsa-sha2-nistp256 blob.
func ParsePublicKeyBlob(blob []byte) ([]byte, error) {
	r := reader{blob}
	alg, ok1 := r.string()
	curve, ok2 := r.string()
	q, ok3 := r.string()
	if !ok1 || !ok2 || !ok3 || len(r.b) != 0 || string(alg) != KeyAlgorithm || string(curve) != curveName || len(q) != 65 {
		return nil, ErrFormat
	}
	return q, nil
}

// VerifySignatureBlob verifies an SSH signature blob for an
// ecdsa-sha2-nistp256 or ssh-mldsa-87 key.
func VerifySignatureBlob(keyBlob, data, sigBlob []byte) error {
	t, _ := KeyType(keyBlob)
	switch {
	case t == MLDSA87Algorithm:
		return verifyMLDSA87(keyBlob, data, sigBlob)
	case isSoftwareType(t):
		return verifySoftware(keyBlob, data, sigBlob)
	}
	return verifyECDSA(keyBlob, data, sigBlob)
}

func verifyECDSA(keyBlob, data, sigBlob []byte) error {
	q, err := ParsePublicKeyBlob(keyBlob)
	if err != nil {
		return err
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), q)
	if err != nil {
		return err
	}
	r := reader{sigBlob}
	alg, ok1 := r.string()
	inner, ok2 := r.string()
	if !ok1 || !ok2 || len(r.b) != 0 || string(alg) != KeyAlgorithm {
		return ErrFormat
	}
	ir := reader{inner}
	rb, ok1 := ir.string()
	sb, ok2 := ir.string()
	if !ok1 || !ok2 || len(ir.b) != 0 {
		return ErrFormat
	}
	h := sha256.Sum256(data)
	if !ecdsa.Verify(pub, h[:], new(big.Int).SetBytes(rb), new(big.Int).SetBytes(sb)) {
		return errors.New("sshwire: signature does not verify")
	}
	return nil
}

// DataKind classifies data handed to the agent.
type DataKind string

const (
	KindUnknown  DataKind = "unknown"
	KindSSHSIG   DataKind = "sshsig"
	KindUserAuth DataKind = "userauth"
	// KindPAM: pam_ssh_agent_auth, or pam_rssh with challenge=pam_ssh_agent_auth
	// (usually sudo on a server).
	KindPAM DataKind = "pam"
)

const (
	msgUserAuthRequest = 50
	methodPublicKey    = "publickey"
	methodHostBound    = "publickey-hostbound-v00@openssh.com"

	msgUserAuthTrustRequest = 54
	pamService              = "pam_ssh_agent_auth"
	pamRequestV1            = 101
	pamMinCookie            = 16
)

// Classification describes what a signature request is for.
type Classification struct {
	Kind DataKind `json:"kind"`
	// SSHSIG
	Namespace     string `json:"namespace,omitempty"`
	HashAlgorithm string `json:"hash_algorithm,omitempty"`
	// userauth
	User      string    `json:"user,omitempty"`
	Service   string    `json:"service,omitempty"`
	HostBound bool      `json:"host_bound,omitempty"`
	Key       proto.B64 `json:"key,omitempty"`
	HostKey   proto.B64 `json:"host_key,omitempty"`
	// pam (Key is set too)
	PAM *PAMRequest `json:"pam,omitempty"`
}

// PAMRequest is what a server's PAM module asks to have signed. All of it is
// the server's own account of itself.
type PAMRequest struct {
	// User is PAM_USER. For sudo that is the account whose authentication is
	// asked for (normally the caller), not the one the command will run as.
	User           string `json:"user"`
	RequestingUser string `json:"requesting_user"`
	Service        string `json:"service"`
	Dir            string `json:"dir,omitempty"`
	// Command is the command line, nil if the module couldn't read it.
	Command []string `json:"command,omitempty"`
	Host    string   `json:"host"`
	Time    uint64   `json:"time"`
}

// Classify parses data per PROTOCOL.md §7. It never fails; unparseable data
// is KindUnknown.
func Classify(data []byte) Classification {
	if c, ok := classifySSHSIG(data); ok {
		return c
	}
	if c, ok := classifyUserAuth(data); ok {
		return c
	}
	if c, ok := classifyPAM(data); ok {
		return c
	}
	return Classification{Kind: KindUnknown}
}

func classifySSHSIG(data []byte) (Classification, bool) {
	if !bytes.HasPrefix(data, []byte("SSHSIG")) {
		return Classification{}, false
	}
	r := reader{data[6:]}
	ns, ok1 := r.string()
	_, ok2 := r.string()
	alg, ok3 := r.string()
	_, ok4 := r.string()
	if !ok1 || !ok2 || !ok3 || !ok4 || len(r.b) != 0 || len(ns) == 0 {
		return Classification{}, false
	}
	return Classification{Kind: KindSSHSIG, Namespace: string(ns), HashAlgorithm: string(alg)}, true
}

func classifyUserAuth(data []byte) (Classification, bool) {
	r := reader{data}
	if _, ok := r.string(); !ok {
		return Classification{}, false
	}
	if b, ok := r.byte(); !ok || b != msgUserAuthRequest {
		return Classification{}, false
	}
	user, ok1 := r.string()
	svc, ok2 := r.string()
	method, ok3 := r.string()
	hasSig, ok4 := r.byte()
	_, ok5 := r.string() // algorithm
	key, ok6 := r.string()
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 || hasSig != 1 {
		return Classification{}, false
	}
	c := Classification{Kind: KindUserAuth, User: string(user), Service: string(svc), Key: key}
	switch string(method) {
	case methodPublicKey:
	case methodHostBound:
		hk, ok := r.string()
		if !ok {
			return Classification{}, false
		}
		c.HostBound, c.HostKey = true, hk
	default:
		return Classification{}, false
	}
	if len(r.b) != 0 {
		return Classification{}, false
	}
	return c, true
}

// PAMData builds the blob pam_ssh_agent_auth asks the agent to sign.
func PAMData(cookie []byte, r PAMRequest, keyBlob []byte) []byte {
	return pamUserAuthData(pamRequestData(cookie, r), r.RequestingUser, keyBlob)
}

func pamRequestData(cookie []byte, r PAMRequest) []byte {
	b := binary.BigEndian.AppendUint32(nil, pamRequestV1)
	b = appendString(b, cookie)
	b = appendString(b, []byte(r.User))
	b = appendString(b, []byte(r.RequestingUser))
	b = appendString(b, []byte(r.Service))
	b = appendString(b, []byte(r.Dir))
	var cmd []byte
	if len(r.Command) > 0 {
		cmd = binary.BigEndian.AppendUint32(nil, uint32(len(r.Command)))
		for _, a := range r.Command {
			cmd = appendString(cmd, []byte(a))
		}
	}
	b = appendString(b, cmd)
	b = appendString(b, []byte(r.Host))
	return binary.BigEndian.AppendUint64(b, r.Time)
}

func pamUserAuthData(request []byte, user string, keyBlob []byte) []byte {
	alg, _ := KeyType(keyBlob)
	b := appendString(nil, request)
	b = append(b, msgUserAuthTrustRequest)
	b = appendString(b, []byte(user))
	b = appendString(b, []byte(pamService))
	b = appendString(b, []byte(methodPublicKey))
	b = append(b, 1)
	b = appendString(b, []byte(alg))
	return appendString(b, keyBlob)
}

func classifyPAM(data []byte) (Classification, bool) {
	none := Classification{}
	r := reader{data}
	request, ok1 := r.string()
	t, ok2 := r.byte()
	outerUser, ok3 := r.string()
	svc, ok4 := r.string()
	method, ok5 := r.string()
	hasSig, ok6 := r.byte()
	_, ok7 := r.string() // algorithm
	key, ok8 := r.string()
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 || !ok7 || !ok8 || len(r.b) != 0 ||
		t != msgUserAuthTrustRequest || string(svc) != pamService || string(method) != methodPublicKey || hasSig != 1 {
		return none, false
	}

	r = reader{request}
	version, ok1 := r.uint32()
	cookie, ok2 := r.string()
	user, ok3 := r.string()
	ruser, ok4 := r.string()
	service, ok5 := r.string()
	dir, ok6 := r.string()
	action, ok7 := r.string()
	host, ok8 := r.string()
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 || !ok7 || !ok8 || len(r.b) != 8 ||
		version != pamRequestV1 || len(cookie) < pamMinCookie || !bytes.Equal(ruser, outerUser) ||
		!utf8.Valid(user) || !utf8.Valid(ruser) || !utf8.Valid(service) || !utf8.Valid(host) {
		return none, false
	}
	p := &PAMRequest{User: string(user), RequestingUser: string(ruser), Service: string(service),
		Dir: string(dir), Host: string(host), Time: binary.BigEndian.Uint64(r.b)}
	if len(action) > 0 {
		r = reader{action}
		n, ok := r.uint32()
		if !ok || n == 0 {
			return none, false
		}
		for ; n > 0; n-- {
			arg, ok := r.string()
			if !ok {
				return none, false
			}
			p.Command = append(p.Command, string(arg))
		}
		if len(r.b) != 0 {
			return none, false
		}
	}
	return Classification{Kind: KindPAM, Key: key, PAM: p}, true
}
