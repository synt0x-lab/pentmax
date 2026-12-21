package mfa

import (
	"strings"

	"rsc.io/qr"
)

// QR is a QR code as a square of modules, one string per row with '1' for
// a dark module. The SPA draws it as SVG rectangles: no image data URI, no
// HTML (the SPA's CSP and Trusted Types stay as they are).
type QR struct {
	Size int
	Rows []string
}

// NewQR encodes text with error correction level M.
func NewQR(text string) (QR, error) {
	c, err := qr.Encode(text, qr.M)
	if err != nil {
		return QR{}, err
	}
	rows := make([]string, c.Size)
	var b strings.Builder
	for y := range c.Size {
		b.Reset()
		for x := range c.Size {
			if c.Black(x, y) {
				b.WriteByte('1')
			} else {
				b.WriteByte('0')
			}
		}
		rows[y] = b.String()
	}
	return QR{Size: c.Size, Rows: rows}, nil
}
