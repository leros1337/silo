package pairing

import (
	"bytes"
	"image/png"
	"testing"
)

func TestQREndpointsPrefersOneIPv4(t *testing.T) {
	in := []string{"http://[fd7a:115c:a1e0::1]:7465", "http://100.64.0.10:7465", "http://mac.tail1234.ts.net:7465"}
	got := QREndpoints(in)
	if len(got) != 1 || got[0] != "http://100.64.0.10:7465" {
		t.Fatalf("got %v", got)
	}
	if got := QREndpoints([]string{"http://[fd7a::1]:7465"}); len(got) != 1 || got[0] != "http://[fd7a::1]:7465" {
		t.Fatalf("ipv6-only: %v", got)
	}
	if got := QREndpoints(nil); len(got) != 0 {
		t.Fatalf("empty: %v", got)
	}
}

func TestQRPNGAndSize(t *testing.T) {
	url := "silo://p/" + string(bytes.Repeat([]byte("A"), 400))
	n, err := QRSize(url)
	if err != nil || n < 21 {
		t.Fatalf("size %d %v", n, err)
	}
	raw, err := QRPNG(url)
	if err != nil {
		t.Fatal(err)
	}
	img, err := png.Decode(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if img.Bounds().Dx() < n*4 {
		t.Fatalf("png too small: %v for %d modules", img.Bounds(), n)
	}
}

func TestQRFitsTerminal(t *testing.T) {
	if !QRFits(41, 120) || QRFits(85, 80) {
		t.Fatal("fit logic wrong")
	}
}

func TestQRPNGHasLogoInCenterAndCleanFinders(t *testing.T) {
	raw, err := QRPNG("silo://p/" + string(bytes.Repeat([]byte("B"), 500)))
	if err != nil {
		t.Fatal(err)
	}
	img, err := png.Decode(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	b := img.Bounds()
	colored := func(x, y int) bool {
		r, g, bl, _ := img.At(x, y).RGBA()
		return !(r == g && g == bl) // neither black, white nor grey: the logo
	}
	cx, cy := b.Dx()/2, b.Dy()/2
	if !colored(cx, cy) {
		t.Fatal("no logo at the centre")
	}
	// Finder-pattern corners stay pure black/white (no logo bleed).
	for _, p := range [][2]int{{b.Dx() / 8, b.Dy() / 8}, {b.Dx() * 7 / 8, b.Dy() / 8}, {b.Dx() / 8, b.Dy() * 7 / 8}} {
		if colored(p[0], p[1]) {
			t.Fatalf("logo pixels near finder pattern at %v", p)
		}
	}
}
