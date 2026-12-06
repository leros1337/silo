package pairing

import (
	"bytes"
	_ "embed"
	"image"
	"image/color"
	"image/draw"
	"image/jpeg"
	"image/png"
	"net/url"
	"strings"

	xdraw "golang.org/x/image/draw"
	"rsc.io/qr"
)

// logoJPEG is the Silo app icon, flattened on white (rendered from
// ios/Silo/AppIcon.icon with Icon Composer's ictool).
//
//go:embed logo.jpg
var logoJPEG []byte

// qrQuietZone matches RenderQR's quiet zone on each side.
const qrQuietZone = 2

// QREndpoints picks what goes into the pairing QR: a single endpoint,
// preferring a Tailscale IPv4 address. The phone learns the full, current
// endpoint list from every sign_request (reply.endpoints), so the QR only needs
// one for the pair_confirm, and fewer bytes make a much smaller code.
func QREndpoints(all []string) []string {
	for _, e := range all {
		if u, err := url.Parse(e); err == nil && !strings.Contains(u.Host, "[") && !strings.Contains(u.Hostname(), ".ts.net") {
			return []string{e}
		}
	}
	if len(all) > 0 {
		return all[:1]
	}
	return []string{}
}

// QRSize is the QR's width in modules (without quiet zone) at level L.
func QRSize(s string) (int, error) {
	c, err := qr.Encode(s, qr.L)
	if err != nil {
		return 0, err
	}
	return c.Size, nil
}

// QRFits reports whether a QR of `modules` modules (half-block rendering: one
// column per module) fits in a terminal `cols` columns wide.
func QRFits(modules, cols int) bool { return modules+2*qrQuietZone <= cols }

// QRPNG renders s as a PNG for scanning from a screen, with the Silo logo on a
// white rounded tile in the centre. The image uses error-correction level Q
// (25 % recoverable) while the tile covers only about 6 % of the symbol, so
// the code stays readable; finder patterns and the quiet zone are untouched.
func QRPNG(s string) ([]byte, error) {
	c, err := qr.Encode(s, qr.Q)
	if err != nil {
		return nil, err
	}
	const scale, quiet = 7, 4 // ≈ 650 px for a pairing code: comfortable on screen
	side := (c.Size + 2*quiet) * scale
	img := image.NewRGBA(image.Rect(0, 0, side, side))
	draw.Draw(img, img.Bounds(), image.White, image.Point{}, draw.Src)
	for y := 0; y < c.Size; y++ {
		for x := 0; x < c.Size; x++ {
			if c.Black(x, y) {
				r := image.Rect((x+quiet)*scale, (y+quiet)*scale, (x+quiet+1)*scale, (y+quiet+1)*scale)
				draw.Draw(img, r, image.Black, image.Point{}, draw.Src)
			}
		}
	}
	if logo, err := jpeg.Decode(bytes.NewReader(logoJPEG)); err == nil {
		// Tile: ~24 % of the symbol width (≈ 6 % of its area), logo inset by a margin.
		tile := c.Size * scale * 24 / 100
		margin := tile / 10
		x0, y0 := (side-tile)/2, (side-tile)/2
		fillRoundedRect(img, image.Rect(x0, y0, x0+tile, y0+tile), tile/5, color.White)
		dst := image.Rect(x0+margin, y0+margin, x0+tile-margin, y0+tile-margin)
		xdraw.CatmullRom.Scale(img, dst, logo, logo.Bounds(), draw.Over, nil)
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// fillRoundedRect paints r with rounded corners of radius rad.
func fillRoundedRect(img *image.RGBA, r image.Rectangle, rad int, c color.Color) {
	for y := r.Min.Y; y < r.Max.Y; y++ {
		for x := r.Min.X; x < r.Max.X; x++ {
			dx, dy := 0, 0
			if x < r.Min.X+rad {
				dx = r.Min.X + rad - x
			} else if x >= r.Max.X-rad {
				dx = x - (r.Max.X - rad - 1)
			}
			if y < r.Min.Y+rad {
				dy = r.Min.Y + rad - y
			} else if y >= r.Max.Y-rad {
				dy = y - (r.Max.Y - rad - 1)
			}
			if dx*dx+dy*dy <= rad*rad {
				img.Set(x, y, c)
			}
		}
	}
}
