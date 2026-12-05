package msg

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/leros1337/silo/proto/go/proto"
)

// Fingerprint is the human-comparable form of a device's signing key
// (PROTOCOL.md §5): the first 8 bytes of SHA-256(sig_pub_x963) as uppercase
// hex in four dash-separated groups, e.g. "3A7F-92C1-04BE-D8E5".
func Fingerprint(sigPubX963 []byte) string {
	sum := sha256.Sum256(sigPubX963)
	h := hexUpper(sum[:8])
	return h[0:4] + "-" + h[4:8] + "-" + h[8:12] + "-" + h[12:16]
}

// SAS is the 6-digit short authentication string both screens show during
// pairing (PROTOCOL.md §5): the first 4 bytes of
// SHA-256("silo/v1/sas\n" + desktopID + "\n" + phoneID + "\n" + b64u(secret))
// as a big-endian uint32, mod 1,000,000, zero-padded.
func SAS(desktopID, phoneID string, secret []byte) string {
	sum := sha256.Sum256([]byte("silo/v1/sas\n" + desktopID + "\n" + phoneID + "\n" + proto.EncodeB64(secret)))
	return fmt.Sprintf("%06d", binary.BigEndian.Uint32(sum[:4])%1_000_000)
}

// FormatSAS renders "482913" as "482 913".
func FormatSAS(sas string) string {
	if len(sas) != 6 {
		return sas
	}
	return sas[:3] + " " + sas[3:]
}

func hexUpper(b []byte) string { return strings.ToUpper(hex.EncodeToString(b)) }
