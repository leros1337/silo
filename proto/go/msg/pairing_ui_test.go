package msg

import (
	"bytes"
	"crypto/sha256"
	"regexp"
	"testing"

	"github.com/leros1337/silo/proto/go/proto"
)

func TestFingerprintFormat(t *testing.T) {
	pub := bytes.Repeat([]byte{0x04}, 65)
	fp := Fingerprint(pub)
	if !regexp.MustCompile(`^[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}$`).MatchString(fp) {
		t.Fatalf("fingerprint %q has wrong shape", fp)
	}
	sum := sha256.Sum256(pub)
	if fp[:4] != hexUpper(sum[:2]) {
		t.Fatalf("fingerprint %q does not start with %s", fp, hexUpper(sum[:2]))
	}
}

func TestSASDeterministicAndSensitive(t *testing.T) {
	secret := bytes.Repeat([]byte{0x5A}, 32)
	a := SAS("desk", "phone", secret)
	if len(a) != 6 || a != SAS("desk", "phone", secret) {
		t.Fatalf("sas %q", a)
	}
	for _, other := range []string{SAS("desk2", "phone", secret), SAS("desk", "phone2", secret), SAS("desk", "phone", bytes.Repeat([]byte{1}, 32))} {
		if other == a {
			t.Fatal("SAS did not change with its inputs")
		}
	}
	if FormatSAS("012345") != "012 345" {
		t.Fatal(FormatSAS("012345"))
	}
}

func TestPairingVectors(t *testing.T) {
	desktop, _ := proto.IdentityFromScalars(label("desktop kem"), label("desktop sig"))
	phone, _ := proto.IdentityFromScalars(label("phone kem"), label("phone sig"))
	secret := bytes.Repeat([]byte{0x5A}, 32)
	// Pinned values: Swift and the Worker must produce exactly these
	// (proto/vectors/pairing.json is generated from the same inputs).
	if got := SAS(desktop.ID(), phone.ID(), secret); got != pinnedSAS {
		t.Fatalf("SAS = %s, pinned %s", got, pinnedSAS)
	}
	if got := Fingerprint(desktop.SigPublic()); got != pinnedDesktopFP {
		t.Fatalf("desktop fingerprint = %s, pinned %s", got, pinnedDesktopFP)
	}
}

func label(s string) []byte {
	h := sha256.Sum256([]byte("silo test vector " + s))
	return h[:]
}
