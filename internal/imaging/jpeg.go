package imaging

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
)

// maxJPEGMarkers bounds the segments skipped before the frame header.
const maxJPEGMarkers = 1024

var errJPEGHeader = errors.New("imaging: no JPEG frame header")

// jpegProgressive reports whether a JPEG's frame is progressive (SOF2,
// SOF6, SOF10, SOF14), by walking the marker segments from the start up to
// the first frame header. Hierarchical and arithmetic-coded frames are
// treated as progressive (the larger memory estimate); the standard decoder
// refuses them anyway.
func jpegProgressive(open func() (io.ReadCloser, error)) (bool, error) {
	rc, err := open()
	if err != nil {
		return false, err
	}
	defer func() { _ = rc.Close() }()
	r := bufio.NewReader(rc)
	var soi [2]byte
	if _, err := io.ReadFull(r, soi[:]); err != nil || soi != [2]byte{0xFF, 0xD8} {
		return false, errJPEGHeader
	}
	for range maxJPEGMarkers {
		b, err := r.ReadByte()
		if err != nil {
			return false, errJPEGHeader
		}
		if b != 0xFF {
			return false, errJPEGHeader
		}
		m, err := r.ReadByte()
		for err == nil && m == 0xFF { // fill bytes
			m, err = r.ReadByte()
		}
		if err != nil {
			return false, errJPEGHeader
		}
		switch {
		case m == 0xC0 || m == 0xC1:
			return false, nil // baseline, extended sequential
		case m >= 0xC2 && m <= 0xCF && m != 0xC4 && m != 0xC8 && m != 0xCC:
			return true, nil
		case m == 0x01 || (m >= 0xD0 && m <= 0xD7):
			continue // no length
		case m == 0xD9 || m == 0xDA:
			return false, errJPEGHeader // end of image or scan before a frame
		}
		var l [2]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return false, errJPEGHeader
		}
		n := int(binary.BigEndian.Uint16(l[:]))
		if n < 2 {
			return false, errJPEGHeader
		}
		if _, err := r.Discard(n - 2); err != nil {
			return false, errJPEGHeader
		}
	}
	return false, errJPEGHeader
}
