// Package imaging makes the renditions of evidence images that pentmax
// shows inline. An uploaded image is never served as uploaded:
// it is decoded and encoded again, which drops every byte that is not
// pixels (EXIF and GPS data, comments, ICC profiles, trailing polyglot
// payloads). Images whose dimensions would need more memory than allowed
// are refused from their header, before anything is decoded
// (decompression bombs), and only one image is decoded at a time.
//
// A failed rendition is a status, not an error: hostile or broken files are
// legitimate evidence. They are kept as files without a preview.
package imaging

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/gif"
	"image/jpeg"
	"image/png"
	"io"

	"golang.org/x/image/webp"
)

// Status is the outcome of making a rendition.
type Status string

// The statuses. They are stored with the evidence and part of the API.
const (
	// StatusAvailable: the rendition was made.
	StatusAvailable Status = "available"
	// StatusNotImage: the file is not an image format with previews (PNG,
	// JPEG, GIF, WebP).
	StatusNotImage Status = "not_image"
	// StatusTooLarge: the image's dimensions exceed the limits, or its
	// rendition would.
	StatusTooLarge Status = "too_large"
	// StatusUnreadable: the file claims an image format but does not
	// decode.
	StatusUnreadable Status = "unreadable"
)

// Media types of renditions.
const (
	TypePNG  = "image/png"
	TypeJPEG = "image/jpeg"
)

// JPEGQuality is the quality of JPEG renditions.
const JPEGQuality = 90

// Limits bound the work of one rendition.
type Limits struct {
	// MaxPixels bounds width × height.
	MaxPixels int64
	// MaxDecodeBytes bounds the estimated memory of the decoded image.
	MaxDecodeBytes int64
	// MaxOutputBytes bounds the encoded rendition, which is held in memory.
	MaxOutputBytes int64
}

// DefaultLimits are part of the memory budget of the pentmax container
// with one decode at a time: 32 megapixels (e.g. a full-page screenshot of
// 1920 × 16,000), at most 128 MiB decoded and 64 MiB encoded.
var DefaultLimits = Limits{MaxPixels: 32_000_000, MaxDecodeBytes: 128 << 20, MaxOutputBytes: 64 << 20}

// formats maps the detected media types with previews to the name
// image.DecodeConfig reports for them.
var formats = map[string]string{
	"image/png":  "png",
	"image/jpeg": "jpeg",
	"image/gif":  "gif",
	"image/webp": "webp",
}

// Supported reports whether a detected media type gets a rendition.
func Supported(contentType string) bool {
	_, ok := formats[contentType]
	return ok
}

// Rendition is an encoded rendition.
type Rendition struct {
	Data          []byte
	ContentType   string
	Width, Height int
}

// Renderer makes renditions, one at a time.
type Renderer struct {
	limits Limits
	slot   chan struct{}
}

// New returns a renderer with the given limits.
func New(l Limits) *Renderer {
	return &Renderer{limits: l, slot: make(chan struct{}, 1)}
}

// Render makes the rendition of a file of the given detected media type.
// open is called up to twice (header, then pixels) and must return the
// file's content from the start each time. The error is non-nil only when
// ctx ends or open fails; everything about the content is a Status.
func (r *Renderer) Render(ctx context.Context, contentType string, open func() (io.ReadCloser, error)) (Rendition, Status, error) {
	format, ok := formats[contentType]
	if !ok {
		return Rendition{}, StatusNotImage, nil
	}
	select {
	case r.slot <- struct{}{}:
	case <-ctx.Done():
		return Rendition{}, "", ctx.Err()
	}
	defer func() { <-r.slot }()
	if err := ctx.Err(); err != nil {
		return Rendition{}, "", err
	}
	return r.render(format, open)
}

func (r *Renderer) render(format string, open func() (io.ReadCloser, error)) (out Rendition, st Status, err error) {
	// The standard decoders are memory-safe Go, but a panic on hostile
	// input must not take the server down.
	defer func() {
		if p := recover(); p != nil {
			out, st, err = Rendition{}, StatusUnreadable, nil
		}
	}()

	head, err := open()
	if err != nil {
		return Rendition{}, "", fmt.Errorf("imaging: opening file: %w", err)
	}
	br := bufio.NewReader(head)
	cfg, got, cerr := image.DecodeConfig(br)
	progressive := false
	if cerr == nil && got == "jpeg" {
		// DecodeConfig read only up to the frame header; scan the markers
		// again from the start for the frame type.
		progressive, cerr = jpegProgressive(open)
	}
	_ = head.Close()
	switch {
	case cerr != nil, got != format:
		// Not what the content sniffing found, or no valid header.
		return Rendition{}, StatusUnreadable, nil
	case cfg.Width <= 0 || cfg.Height <= 0:
		return Rendition{}, StatusUnreadable, nil
	}
	pixels := int64(cfg.Width) * int64(cfg.Height)
	if pixels > r.limits.MaxPixels || pixels*bytesPerPixel(format, cfg.ColorModel, progressive) > r.limits.MaxDecodeBytes {
		return Rendition{}, StatusTooLarge, nil
	}

	body, err := open()
	if err != nil {
		return Rendition{}, "", fmt.Errorf("imaging: opening file: %w", err)
	}
	defer func() { _ = body.Close() }()
	img, derr := decode(format, bufio.NewReader(body))
	if derr != nil {
		return Rendition{}, StatusUnreadable, nil
	}
	b := img.Bounds()
	// A frame larger than the header announced would have escaped the
	// limits above.
	if b.Dx() <= 0 || b.Dy() <= 0 || b.Dx() > cfg.Width || b.Dy() > cfg.Height {
		return Rendition{}, StatusUnreadable, nil
	}

	buf := &limitedBuffer{max: r.limits.MaxOutputBytes}
	ct := TypePNG
	if format == "jpeg" {
		ct = TypeJPEG
		err = jpeg.Encode(buf, img, &jpeg.Options{Quality: JPEGQuality})
	} else {
		err = (&png.Encoder{CompressionLevel: png.DefaultCompression}).Encode(buf, img)
	}
	switch {
	case errors.Is(err, errOutputTooLarge):
		return Rendition{}, StatusTooLarge, nil
	case err != nil:
		return Rendition{}, StatusUnreadable, nil
	}
	return Rendition{Data: buf.Bytes(), ContentType: ct, Width: b.Dx(), Height: b.Dy()}, StatusAvailable, nil
}

// decode uses the decoder of the expected format only, so that a file
// cannot pick another decoder than the one its header was checked with.
func decode(format string, r io.Reader) (image.Image, error) {
	switch format {
	case "png":
		return png.Decode(r)
	case "jpeg":
		return jpeg.Decode(r)
	case "gif":
		// The first frame only.
		return gif.Decode(r)
	case "webp":
		return webp.Decode(r)
	default:
		return nil, errors.New("imaging: unsupported format")
	}
}

// bytesPerPixel estimates the memory a decoder allocates per pixel, from
// the header's color model. Progressive JPEGs keep all DCT coefficients
// (64 int16 per 8 × 8 block and component, 2 bytes per pixel and
// component) besides the output.
func bytesPerPixel(format string, m color.Model, progressive bool) int64 {
	var n int64
	switch m {
	case color.GrayModel:
		n = 1
	case color.Gray16Model:
		n = 2
	case color.YCbCrModel:
		n = 3
	case color.RGBAModel, color.NRGBAModel, color.CMYKModel, color.NYCbCrAModel:
		n = 4
	case color.RGBA64Model, color.NRGBA64Model:
		n = 8
	default:
		if _, ok := m.(color.Palette); ok {
			n = 1
		} else {
			n = 8 // unknown: assume the largest
		}
	}
	if format == "jpeg" && progressive {
		components := int64(3)
		switch m {
		case color.GrayModel:
			components = 1
		case color.CMYKModel:
			components = 4
		}
		n += 2 * components
	}
	return n
}

var errOutputTooLarge = errors.New("imaging: rendition exceeds the output limit")

// limitedBuffer refuses to grow beyond max bytes.
type limitedBuffer struct {
	bytes.Buffer
	max int64
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if int64(b.Len()+len(p)) > b.max {
		return 0, errOutputTooLarge
	}
	return b.Buffer.Write(p)
}
