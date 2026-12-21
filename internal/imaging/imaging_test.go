package imaging

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"image"
	"image/color"
	"image/gif"
	"image/jpeg"
	"image/png"
	"io"
	"testing"
	"time"
)

func opener(b []byte) func() (io.ReadCloser, error) {
	return func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(b)), nil }
}

func testImage(w, h int) *image.NRGBA {
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := range h {
		for x := range w {
			img.Set(x, y, color.NRGBA{R: uint8(x * 7), G: uint8(y * 13), B: uint8(x + y), A: 255})
		}
	}
	return img
}

func encodePNG(t *testing.T, img image.Image) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// pngChunk builds a PNG chunk with its CRC.
func pngChunk(typ string, data []byte) []byte {
	var b bytes.Buffer
	_ = binary.Write(&b, binary.BigEndian, uint32(len(data))) //nolint:gosec // G115: small test chunks.
	b.WriteString(typ)
	b.Write(data)
	crc := crc32.NewIEEE()
	crc.Write([]byte(typ))
	crc.Write(data)
	_ = binary.Write(&b, binary.BigEndian, crc.Sum32())
	return b.Bytes()
}

// withChunk inserts a chunk right after IHDR (8-byte signature, 25-byte
// IHDR chunk).
func withChunk(p, chunk []byte) []byte {
	out := append([]byte{}, p[:33]...)
	out = append(out, chunk...)
	return append(out, p[33:]...)
}

func render(t *testing.T, r *Renderer, ct string, data []byte) (Rendition, Status) {
	t.Helper()
	out, st, err := r.Render(context.Background(), ct, opener(data))
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	return out, st
}

func TestPNGRenditionDropsEverythingButPixels(t *testing.T) {
	t.Parallel()

	src := testImage(40, 30)
	clean := encodePNG(t, src)
	// A polyglot: metadata chunks with a script, and an HTML page plus a
	// ZIP archive appended after IEND.
	hostile := withChunk(clean, pngChunk("tEXt", []byte("Comment\x00<script>alert(1)</script>")))
	hostile = withChunk(hostile, pngChunk("eXIf", []byte("MM\x00*GPS-SECRET-LOCATION")))
	hostile = append(hostile, []byte("<html><script>alert(document.domain)</script></html>PK\x03\x04zip-payload")...)

	out, st := render(t, New(DefaultLimits), "image/png", hostile)
	if st != StatusAvailable {
		t.Fatalf("status = %s, want available", st)
	}
	if out.ContentType != TypePNG || out.Width != 40 || out.Height != 30 {
		t.Fatalf("rendition = %s %dx%d", out.ContentType, out.Width, out.Height)
	}
	for _, s := range []string{"<script", "GPS-SECRET", "tEXt", "eXIf", "PK\x03\x04", "<html"} {
		if bytes.Contains(out.Data, []byte(s)) {
			t.Errorf("rendition still contains %q", s)
		}
	}
	got, err := png.Decode(bytes.NewReader(out.Data))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []image.Point{{0, 0}, {39, 29}, {17, 11}} {
		if a, b := color.NRGBAModel.Convert(got.At(p.X, p.Y)), src.At(p.X, p.Y); a != b {
			t.Errorf("pixel %v = %v, want %v", p, a, b)
		}
	}
}

func TestJPEGRenditionDropsEXIF(t *testing.T) {
	t.Parallel()

	var b bytes.Buffer
	if err := jpeg.Encode(&b, testImage(64, 48), &jpeg.Options{Quality: 95}); err != nil {
		t.Fatal(err)
	}
	raw := b.Bytes()
	// APP1 Exif segment with a GPS marker right after SOI.
	payload := []byte("Exif\x00\x00MM\x00*GPSLatitude=47.4979;GPSLongitude=19.0402")
	app1 := binary.BigEndian.AppendUint16([]byte{0xFF, 0xE1}, uint16(len(payload)+2)) //nolint:gosec // G115: short test payload.
	withExif := append(append(append([]byte{}, raw[:2]...), append(app1, payload...)...), raw[2:]...)

	out, st := render(t, New(DefaultLimits), "image/jpeg", withExif)
	if st != StatusAvailable || out.ContentType != TypeJPEG || out.Width != 64 || out.Height != 48 {
		t.Fatalf("got %s %s %dx%d", st, out.ContentType, out.Width, out.Height)
	}
	for _, s := range []string{"Exif", "GPSLatitude", "47.4979"} {
		if bytes.Contains(out.Data, []byte(s)) {
			t.Errorf("rendition still contains %q", s)
		}
	}
}

// bombPNG is a valid RGBA PNG header claiming w × h pixels with almost no data.
func bombPNG(w, h uint32, depth byte) []byte {
	var ihdr bytes.Buffer
	_ = binary.Write(&ihdr, binary.BigEndian, w)
	_ = binary.Write(&ihdr, binary.BigEndian, h)
	ihdr.Write([]byte{depth, 6, 0, 0, 0}) // RGBA
	out := []byte("\x89PNG\r\n\x1a\n")
	out = append(out, pngChunk("IHDR", ihdr.Bytes())...)
	// A tiny zlib stream; the decoder must never get this far.
	out = append(out, pngChunk("IDAT", []byte{0x78, 0x9c, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01})...)
	return append(out, pngChunk("IEND", nil)...)
}

func TestDecompressionBombIsRefusedFromTheHeader(t *testing.T) {
	t.Parallel()

	r := New(DefaultLimits)
	start := time.Now()
	for _, data := range [][]byte{
		bombPNG(100_000, 100_000, 8), // 10 gigapixels RGBA
		bombPNG(65_535, 1, 8),        // fits in pixels, valid
		bombPNG(8_000, 5_000, 8),     // 40 MP > 32 MP
		bombPNG(5_000, 4_000, 16),    // 20 MP but 16-bit RGBA: 160 MB > 128 MiB
	} {
		_, st := render(t, r, "image/png", data)
		w := binary.BigEndian.Uint32(data[16:20])
		if w == 65_535 {
			// Within the limits: decoding fails on the missing data.
			if st != StatusUnreadable {
				t.Errorf("thin image: status = %s, want unreadable", st)
			}
			continue
		}
		if st != StatusTooLarge {
			t.Errorf("%d px wide: status = %s, want too_large", w, st)
		}
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("refusing bombs took %s; the decoder must not have run", d)
	}
}

func TestMemoryEstimateDependsOnBitDepth(t *testing.T) {
	t.Parallel()

	// 100 × 100 at 8 bits RGBA = 40,000 bytes; at 16 bits 80,000.
	r := New(Limits{MaxPixels: 1 << 20, MaxDecodeBytes: 50_000, MaxOutputBytes: 1 << 20})
	img8 := testImage(100, 100)
	if _, st := render(t, r, "image/png", encodePNG(t, img8)); st != StatusAvailable {
		t.Errorf("8-bit: status = %s, want available", st)
	}
	img16 := image.NewNRGBA64(image.Rect(0, 0, 100, 100))
	if _, st := render(t, r, "image/png", encodePNG(t, img16)); st != StatusTooLarge {
		t.Errorf("16-bit: status = %s, want too_large", st)
	}
}

func TestOutputLimit(t *testing.T) {
	t.Parallel()

	r := New(Limits{MaxPixels: 1 << 20, MaxDecodeBytes: 1 << 24, MaxOutputBytes: 100})
	if _, st := render(t, r, "image/png", encodePNG(t, testImage(64, 64))); st != StatusTooLarge {
		t.Errorf("status = %s, want too_large", st)
	}
}

func TestUnreadableAndUnsupported(t *testing.T) {
	t.Parallel()

	r := New(DefaultLimits)
	good := encodePNG(t, testImage(20, 20))
	cases := []struct {
		name, ct string
		data     []byte
		want     Status
	}{
		{"truncated", "image/png", good[:len(good)/2], StatusUnreadable},
		{"garbage", "image/png", []byte("\x89PNG\r\n\x1a\nnot really"), StatusUnreadable},
		{"format differs from detected type", "image/gif", good, StatusUnreadable},
		{"pdf", "application/pdf", []byte("%PDF-1.7"), StatusNotImage},
		{"svg is never rendered", "image/svg+xml", []byte("<svg/>"), StatusNotImage},
		{"bmp has no preview", "image/bmp", []byte("BM"), StatusNotImage},
		{"empty", "image/jpeg", nil, StatusUnreadable},
	}
	for _, c := range cases {
		if _, st := render(t, r, c.ct, c.data); st != c.want {
			t.Errorf("%s: status = %s, want %s", c.name, st, c.want)
		}
	}
}

func TestGIFFirstFrameOnly(t *testing.T) {
	t.Parallel()

	pal := color.Palette{color.Black, color.White}
	f1 := image.NewPaletted(image.Rect(0, 0, 10, 10), pal)
	f2 := image.NewPaletted(image.Rect(0, 0, 10, 10), pal)
	for i := range f2.Pix {
		f2.Pix[i] = 1
	}
	var b bytes.Buffer
	if err := gif.EncodeAll(&b, &gif.GIF{Image: []*image.Paletted{f1, f2}, Delay: []int{0, 0}}); err != nil {
		t.Fatal(err)
	}
	out, st := render(t, New(DefaultLimits), "image/gif", b.Bytes())
	if st != StatusAvailable || out.ContentType != TypePNG {
		t.Fatalf("got %s %s", st, out.ContentType)
	}
	img, err := png.Decode(bytes.NewReader(out.Data))
	if err != nil {
		t.Fatal(err)
	}
	if r, _, _, _ := img.At(5, 5).RGBA(); r != 0 {
		t.Error("rendition shows a later frame, want the first (black)")
	}
}

func TestWebP(t *testing.T) {
	t.Parallel()

	// A 1 × 1 lossless WebP.
	data, err := base64.StdEncoding.DecodeString("UklGRhoAAABXRUJQVlA4TA0AAAAvAAAAEAcQERGIiP4HAA==")
	if err != nil {
		t.Fatal(err)
	}
	out, st := render(t, New(DefaultLimits), "image/webp", data)
	if st != StatusAvailable || out.ContentType != TypePNG || out.Width != 1 || out.Height != 1 {
		t.Fatalf("got %s %s %dx%d", st, out.ContentType, out.Width, out.Height)
	}
}

func TestJPEGProgressiveDetection(t *testing.T) {
	t.Parallel()

	seg := func(marker byte, body ...byte) []byte {
		return append([]byte{0xFF, marker, 0, byte(len(body) + 2)}, body...) //nolint:gosec // G115: short test segments.
	}
	soi := []byte{0xFF, 0xD8}
	cases := []struct {
		name    string
		data    []byte
		want    bool
		wantErr bool
	}{
		{"baseline", append(append(append([]byte{}, soi...), seg(0xE0, 'J', 'F')...), seg(0xC0, 8)...), false, false},
		{"progressive", append(append(append([]byte{}, soi...), seg(0xE1, 'E')...), seg(0xC2, 8)...), true, false},
		{"fill bytes", append(append([]byte{}, soi...), append([]byte{0xFF, 0xFF}, seg(0xC2, 8)...)...), true, false},
		{"scan before frame", append(append([]byte{}, soi...), seg(0xDA, 1)...), false, true},
		{"no SOI", seg(0xC0, 8), false, true},
		{"truncated", append(append([]byte{}, soi...), 0xFF, 0xE0, 0x10), false, true},
	}
	for _, c := range cases {
		got, err := jpegProgressive(opener(c.data))
		if (err != nil) != c.wantErr || got != c.want {
			t.Errorf("%s: got %v, %v; want %v, error %v", c.name, got, err, c.want, c.wantErr)
		}
	}
	// A real (baseline) JPEG from the standard encoder.
	var b bytes.Buffer
	if err := jpeg.Encode(&b, testImage(8, 8), nil); err != nil {
		t.Fatal(err)
	}
	if p, err := jpegProgressive(opener(b.Bytes())); err != nil || p {
		t.Errorf("standard JPEG: progressive = %v, %v", p, err)
	}
}

func TestProgressiveJPEGCountsCoefficients(t *testing.T) {
	t.Parallel()

	if got := bytesPerPixel("jpeg", color.YCbCrModel, false); got != 3 {
		t.Errorf("baseline YCbCr = %d, want 3", got)
	}
	if got := bytesPerPixel("jpeg", color.YCbCrModel, true); got != 9 {
		t.Errorf("progressive YCbCr = %d, want 9", got)
	}
	if got := bytesPerPixel("png", color.Palette{color.Black}, false); got != 1 {
		t.Errorf("paletted = %d, want 1", got)
	}
	if got := bytesPerPixel("png", color.ModelFunc(func(c color.Color) color.Color { return c }), false); got != 8 {
		t.Errorf("unknown model = %d, want 8", got)
	}
}

func TestOneDecodeAtATime(t *testing.T) {
	t.Parallel()

	r := New(DefaultLimits)
	r.slot <- struct{}{} // another rendition is running
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, _, err := r.Render(ctx, "image/png", opener(encodePNG(t, testImage(2, 2))))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want deadline exceeded while waiting for the slot", err)
	}
	<-r.slot
	if _, st := render(t, r, "image/png", encodePNG(t, testImage(2, 2))); st != StatusAvailable {
		t.Errorf("after the slot is free: status = %s", st)
	}
}

func TestOpenFailureIsAnError(t *testing.T) {
	t.Parallel()

	boom := errors.New("backend down")
	_, _, err := New(DefaultLimits).Render(context.Background(), "image/png", func() (io.ReadCloser, error) { return nil, boom })
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v, want the open error", err)
	}
}

func FuzzRender(f *testing.F) {
	for _, s := range [][]byte{bombPNG(10, 10, 8), bombPNG(1<<20, 1<<20, 8), []byte("\xff\xd8\xff\xc2\x00\x0b")} {
		f.Add(s)
	}
	r := New(Limits{MaxPixels: 1 << 16, MaxDecodeBytes: 1 << 20, MaxOutputBytes: 1 << 20})
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, ct := range []string{"image/png", "image/jpeg", "image/gif", "image/webp"} {
			out, st, err := r.Render(context.Background(), ct, opener(data))
			if err != nil {
				t.Fatalf("%s: unexpected error %v", ct, err)
			}
			if st == StatusAvailable && (len(out.Data) == 0 || int64(out.Width)*int64(out.Height) > 1<<16) {
				t.Fatalf("%s: invalid rendition %dx%d, %d bytes", ct, out.Width, out.Height, len(out.Data))
			}
		}
	})
}
