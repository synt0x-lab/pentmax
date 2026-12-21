//go:build integration

package attachments_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"image"
	"image/color"
	"image/png"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/attachments"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/audit/audittest"
	"github.com/synt0x-lab/pentmax/internal/findings"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/imaging"
	"github.com/synt0x-lab/pentmax/internal/markdown"
	"github.com/synt0x-lab/pentmax/internal/storage"
)

// withService replaces the env's service with one built from opts.
func (e *env) withService(opts attachments.Options) {
	opts.DB, opts.Audit, opts.Keys, opts.Backend = e.db, e.rec, e.keys, e.backend
	if opts.MaxBytes == 0 {
		opts.MaxBytes = 1 << 20
	}
	e.svc = attachments.New(opts)
}

func (e *env) finding(t *testing.T, title string) findings.Finding {
	t.Helper()
	f, err := e.findingsSvc().Create(t.Context(), e.peteSc, e.pete, e.own, findings.Input{Title: title, Severity: "high"})
	if err != nil {
		t.Fatalf("creating finding: %v", err)
	}
	return f
}

func (e *env) findingsSvc() *findings.Service {
	return findings.New(findings.Options{DB: e.db, Audit: e.rec, Blobs: e.svc})
}

func (e *env) uploadEvidence(t *testing.T, fid id.ID, name string, data []byte) attachments.Evidence {
	t.Helper()
	ev, err := e.svc.UploadEvidence(t.Context(), e.peteSc, e.pete, e.own, fid, name, int64(len(data)), bytes.NewReader(data))
	if err != nil {
		t.Fatalf("UploadEvidence(%s): %v", name, err)
	}
	return ev
}

func (e *env) blobs(t *testing.T) []string {
	t.Helper()
	var keys []string
	if err := e.backend.List(t.Context(), time.Now().Add(time.Hour), func(o storage.Object) error {
		keys = append(keys, o.Key)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return keys
}

func (e *env) reservations(t *testing.T) int {
	t.Helper()
	var n int
	if err := e.db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM upload_reservations WHERE engagement_id = ?", e.own).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func readAll(t *testing.T, d *attachments.Download) []byte {
	t.Helper()
	defer func() { _ = d.Close() }()
	b, err := io.ReadAll(d)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func screenshot(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := range h {
		for x := range w {
			img.Set(x, y, color.NRGBA{R: uint8(x), G: uint8(y), B: 200, A: 255})
		}
	}
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func chunk(typ string, data []byte) []byte {
	var b bytes.Buffer
	_ = binary.Write(&b, binary.BigEndian, uint32(len(data))) //nolint:gosec // G115: small test chunks.
	b.WriteString(typ)
	b.Write(data)
	c := crc32.NewIEEE()
	c.Write([]byte(typ))
	c.Write(data)
	_ = binary.Write(&b, binary.BigEndian, c.Sum32())
	return b.Bytes()
}

// hostilePNG is a valid screenshot with a metadata chunk holding a script
// and an HTML page appended after IEND (a polyglot).
func hostilePNG(t *testing.T) []byte {
	t.Helper()
	p := screenshot(t, 30, 20)
	out := append([]byte{}, p[:33]...)
	out = append(out, chunk("tEXt", []byte("GPS\x0047.49N 19.04E <script>alert(1)</script>"))...)
	out = append(out, p[33:]...)
	return append(out, []byte("<html><script>alert(document.cookie)</script>")...)
}

// bombPNG claims 100,000 × 100,000 pixels in a few bytes.
func bombPNG() []byte {
	var ihdr bytes.Buffer
	_ = binary.Write(&ihdr, binary.BigEndian, uint32(100_000))
	_ = binary.Write(&ihdr, binary.BigEndian, uint32(100_000))
	ihdr.Write([]byte{8, 6, 0, 0, 0})
	out := []byte("\x89PNG\r\n\x1a\n")
	out = append(out, chunk("IHDR", ihdr.Bytes())...)
	out = append(out, chunk("IDAT", []byte{0x78, 0x9c, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01})...)
	return append(out, chunk("IEND", nil)...)
}

func TestEvidenceImages(t *testing.T) {
	t.Parallel()

	backends(t, func(t *testing.T, newBackend func(t *testing.T) storage.Backend) {
		e := newEnv(t, newBackend(t))
		f := e.finding(t, "Stored XSS")

		hostile := hostilePNG(t)
		ev := e.uploadEvidence(t, f.ID, "admin panel.png", hostile)
		if ev.Number != 1 || ev.Preview != imaging.StatusAvailable || ev.Width != 30 || ev.Height != 20 || ev.ContentType != "image/png" {
			t.Fatalf("evidence = %+v", ev)
		}
		sum := sha256.Sum256(hostile)
		if !bytes.Equal(ev.SHA256, sum[:]) || ev.Size != int64(len(hostile)) {
			t.Error("the original's hash or size is not the uploaded file's")
		}

		// The original is kept byte for byte (chain of custody).
		d, err := e.svc.OpenEvidence(t.Context(), e.peteSc, e.pete, e.own, f.ID, ev.ID, false)
		if err != nil {
			t.Fatal(err)
		}
		if got := readAll(t, d); !bytes.Equal(got, hostile) {
			t.Error("the original differs from the upload")
		}
		// The preview carries pixels only.
		d, err = e.svc.OpenEvidence(t.Context(), e.peteSc, e.pete, e.own, f.ID, ev.ID, true)
		if err != nil {
			t.Fatal(err)
		}
		if d.ContentType != imaging.TypePNG {
			t.Errorf("preview type = %s", d.ContentType)
		}
		preview := readAll(t, d)
		for _, s := range []string{"<script", "GPS", "<html", "tEXt"} {
			if bytes.Contains(preview, []byte(s)) {
				t.Errorf("preview contains %q", s)
			}
		}
		if img, err := png.Decode(bytes.NewReader(preview)); err != nil || img.Bounds().Dx() != 30 {
			t.Errorf("preview does not decode as the screenshot: %v", err)
		}

		// Not an image, a bomb, a broken image: stored without a preview.
		for _, c := range []struct {
			name string
			data []byte
			want imaging.Status
		}{
			{"request.txt", []byte("GET /admin HTTP/1.1\r\nHost: target\r\n"), imaging.StatusNotImage},
			{"bomb.png", bombPNG(), imaging.StatusTooLarge},
			{"broken.png", hostile[:60], imaging.StatusUnreadable},
			{"shell.svg", []byte(`<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>`), imaging.StatusNotImage},
		} {
			got := e.uploadEvidence(t, f.ID, c.name, c.data)
			if got.Preview != c.want || got.Width != 0 {
				t.Errorf("%s: preview = %s (%dx%d), want %s", c.name, got.Preview, got.Width, got.Height, c.want)
			}
			if _, err := e.svc.OpenEvidence(t.Context(), e.peteSc, e.pete, e.own, f.ID, got.ID, true); !errors.Is(err, attachments.ErrNotFound) {
				t.Errorf("%s: preview err = %v, want not found", c.name, err)
			}
		}
		list, err := e.svc.ListEvidence(t.Context(), e.peteSc, e.own, f.ID)
		if err != nil || len(list) != 5 {
			t.Fatalf("list = %d, %v", len(list), err)
		}
		for i, v := range list {
			if v.Number != i+1 || v.Position != i {
				t.Errorf("item %d: number %d, position %d", i, v.Number, v.Position)
			}
		}
		// Original + preview of the first, one blob for each of the others.
		if n := len(e.blobs(t)); n != 6 {
			t.Errorf("%d blobs, want 6", n)
		}
		if n := e.reservations(t); n != 0 {
			t.Errorf("%d reservations left", n)
		}
	})
}

func TestEvidenceIsScoped(t *testing.T) {
	t.Parallel()

	e := newEnv(t, newVolume(t))
	f := e.finding(t, "IDOR")
	ev := e.uploadEvidence(t, f.ID, "a.txt", []byte("x"))
	ctx := t.Context()
	other := mustNewID(t)

	checks := map[string]error{}
	_, checks["list"] = e.svc.ListEvidence(ctx, e.paulSc, e.own, f.ID)
	_, checks["upload"] = e.svc.UploadEvidence(ctx, e.paulSc, e.pete, e.own, f.ID, "b.txt", 1, strings.NewReader("y"))
	_, checks["open"] = e.svc.OpenEvidence(ctx, e.paulSc, e.pete, e.own, f.ID, ev.ID, false)
	_, checks["preview"] = e.svc.OpenEvidence(ctx, e.paulSc, e.pete, e.own, f.ID, ev.ID, true)
	_, checks["storage"] = e.svc.Storage(ctx, e.paulSc, e.own)
	// Wrong finding or engagement for an existing piece of evidence.
	_, checks["open via other finding"] = e.svc.OpenEvidence(ctx, e.all, e.ada, e.own, other, ev.ID, false)
	_, checks["list of missing finding"] = e.svc.ListEvidence(ctx, e.all, e.own, other)
	_, checks["upload to missing finding"] = e.svc.UploadEvidence(ctx, e.all, e.ada, e.own, other, "b.txt", 1, strings.NewReader("y"))
	for what, err := range checks {
		if !errors.Is(err, attachments.ErrNotFound) {
			t.Errorf("%s: err = %v, want not found", what, err)
		}
	}
	// Changes reach a foreign engagement only through the engagement lock,
	// which the scope denies.
	if _, err := e.svc.UpdateEvidence(ctx, e.paulSc, e.pete, e.own, f.ID, ev.ID, ev.Version, "x"); !errors.Is(err, attachments.ErrNotFound) {
		t.Errorf("update: %v", err)
	}
	if err := e.svc.DeleteEvidence(ctx, e.paulSc, e.pete, e.own, f.ID, ev.ID, ev.Version); !errors.Is(err, attachments.ErrNotFound) {
		t.Errorf("delete: %v", err)
	}
	// Evidence never shows up among the engagement's general files.
	files, err := e.svc.List(ctx, e.all, e.own, attachments.EngagementFiles())
	if err != nil || len(files) != 0 {
		t.Errorf("general files = %d, %v", len(files), err)
	}
	if _, err := e.svc.Open(ctx, e.all, e.ada, e.own, attachments.EngagementFiles(), ev.ID); !errors.Is(err, attachments.ErrNotFound) {
		t.Errorf("evidence opened as a general file: %v", err)
	}
}

func TestEvidenceEditsAndReferences(t *testing.T) {
	t.Parallel()

	e := newEnv(t, newVolume(t))
	ctx := t.Context()
	fsvc := e.findingsSvc()
	f := e.finding(t, "SQL injection")
	one := e.uploadEvidence(t, f.ID, "one.txt", []byte("1"))
	two := e.uploadEvidence(t, f.ID, "two.txt", []byte("2"))
	three := e.uploadEvidence(t, f.ID, "three.txt", []byte("3"))

	// Caption with optimistic concurrency.
	up, err := e.svc.UpdateEvidence(ctx, e.peteSc, e.pete, e.own, f.ID, one.ID, one.Version, "  Login request  ")
	if err != nil || up.Caption != "Login request" || up.Version != one.Version+1 {
		t.Fatalf("caption = %q v%d, %v", up.Caption, up.Version, err)
	}
	if _, err := e.svc.UpdateEvidence(ctx, e.peteSc, e.pete, e.own, f.ID, one.ID, one.Version, "x"); !errors.Is(err, attachments.ErrVersionMismatch) {
		t.Errorf("stale caption update: %v", err)
	}
	var fe *attachments.FieldError
	if _, err := e.svc.UpdateEvidence(ctx, e.peteSc, e.pete, e.own, f.ID, one.ID, up.Version, "two\nlines"); !errors.As(err, &fe) || fe.Field != "caption" {
		t.Errorf("multi-line caption: %v", err)
	}
	if _, err := e.svc.UpdateEvidence(ctx, e.peteSc, e.pete, e.own, f.ID, one.ID, up.Version, strings.Repeat("a", 501)); !errors.As(err, &fe) || fe.Reason != attachments.ReasonTooLong {
		t.Errorf("long caption: %v", err)
	}

	// Reorder: a permutation only.
	got, err := e.svc.ReorderEvidence(ctx, e.peteSc, e.pete, e.own, f.ID, []id.ID{three.ID, one.ID, two.ID})
	if err != nil || len(got) != 3 || got[0].ID != three.ID || got[2].ID != two.ID {
		t.Fatalf("reorder = %v, %v", got, err)
	}
	for _, bad := range [][]id.ID{{one.ID, two.ID}, {one.ID, two.ID, two.ID}, {one.ID, two.ID, mustNewID(t)}} {
		if _, err := e.svc.ReorderEvidence(ctx, e.peteSc, e.pete, e.own, f.ID, bad); !errors.As(err, &fe) || fe.Reason != attachments.ReasonMismatch {
			t.Errorf("order %v: %v", bad, err)
		}
	}

	// References: a new finding cannot reference evidence; an existing one
	// only its own numbers.
	_, err = fsvc.Create(ctx, e.peteSc, e.pete, e.own, findings.Input{Title: "x", Severity: "low", Description: "![a](evidence:1)"})
	var ffe *findings.FieldError
	if !errors.As(err, &ffe) || ffe.Field != "description" || ffe.Reason != findings.ReasonUnknownEvidence {
		t.Errorf("new finding with a reference: %v", err)
	}
	f, err = fsvc.Get(ctx, e.peteSc, e.own, f.ID)
	if err != nil {
		t.Fatal(err)
	}
	in := findings.Input{Title: f.Title, Severity: "high", Impact: "See ![the request](evidence:9)."}
	if _, err := fsvc.Update(ctx, e.peteSc, e.pete, e.own, f.ID, f.Version, in); !errors.As(err, &ffe) || ffe.Field != "impact" {
		t.Errorf("unknown number: %v", err)
	}
	in.Impact = "See ![the request](evidence:1) and ![](evidence:2)."
	f, err = fsvc.Update(ctx, e.peteSc, e.pete, e.own, f.ID, f.Version, in)
	if err != nil {
		t.Fatalf("valid references: %v", err)
	}
	if refs := markdown.EvidenceRefs(f.Docs.Impact); !slices.Equal(refs, []int{1, 2}) {
		t.Errorf("impact tree references %v", refs)
	}

	// Referenced evidence cannot be deleted; unreferenced can.
	if err := e.svc.DeleteEvidence(ctx, e.peteSc, e.pete, e.own, f.ID, one.ID, up.Version); !errors.Is(err, attachments.ErrEvidenceReferenced) {
		t.Fatalf("deleting referenced evidence: %v", err)
	}
	blobsBefore := len(e.blobs(t))
	if err := e.svc.DeleteEvidence(ctx, e.peteSc, e.pete, e.own, f.ID, three.ID, three.Version); err != nil {
		t.Fatalf("deleting unreferenced evidence: %v", err)
	}
	if n := len(e.blobs(t)); n != blobsBefore-1 {
		t.Errorf("%d blobs after deleting evidence, want %d", n, blobsBefore-1)
	}
	// Numbers are never reused.
	four := e.uploadEvidence(t, f.ID, "four.txt", []byte("4"))
	if four.Number != 4 {
		t.Errorf("number after a deletion = %d, want 4", four.Number)
	}

	// The audit log names IDs, never file names or captions.
	for _, ev := range audittest.Events(t, e.db) {
		for _, v := range ev.Details {
			if strings.Contains(v, "one.txt") || strings.Contains(v, "Login request") {
				t.Errorf("%s records %q", ev.Action, v)
			}
		}
	}
	if _, ok := audittest.Find(t, e.db, audit.ActionEvidenceUpdate, audit.OutcomeSuccess); !ok {
		t.Error("no evidence.update event")
	}

	// Deleting the finding deletes its evidence and removes the blobs.
	before := len(e.blobs(t))
	if before == 0 {
		t.Fatal("no blobs before deleting the finding")
	}
	if err := fsvc.Delete(ctx, e.peteSc, e.pete, e.own, f.ID, f.Version); err != nil {
		t.Fatal(err)
	}
	if n := len(e.blobs(t)); n != 0 {
		t.Errorf("%d blobs left after deleting the finding", n)
	}
}

func newVolume(t *testing.T) storage.Backend {
	t.Helper()
	v, err := storage.OpenVolume(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = v.Close() })
	return v
}

func mustNewID(t *testing.T) id.ID {
	t.Helper()
	v, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// blockingReader delivers its data only after release is closed, so that an
// upload holds its reservation while another one is checked.
type blockingReader struct {
	r       io.Reader
	release chan struct{}
	started chan struct{}
	once    sync.Once
}

func (b *blockingReader) Read(p []byte) (int, error) {
	b.once.Do(func() { close(b.started) })
	<-b.release
	return b.r.Read(p)
}

// countingReader records whether anything was read.
type countingReader struct {
	r    io.Reader
	read int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.read += n
	return n, err
}

// TestQuotaReservesBeforeReading: while one upload streams, its size is
// reserved, so a second one that would not fit next to it is refused before
// a byte of its body is read; nothing of it is stored.
func TestQuotaReservesBeforeReading(t *testing.T) {
	t.Parallel()

	e := newEnv(t, newVolume(t))
	e.withService(attachments.Options{Quota: 100_000})
	ctx := t.Context()

	first := &blockingReader{r: bytes.NewReader(make([]byte, 60_000)), release: make(chan struct{}), started: make(chan struct{})}
	done := make(chan error, 1)
	go func() {
		_, err := e.svc.Upload(ctx, e.peteSc, e.pete, e.own, attachments.EngagementFiles(), "first.bin", 60_000, first)
		done <- err
	}()
	select {
	case <-first.started: // reserved and streaming
	case err := <-done:
		t.Fatalf("first upload ended before streaming: %v", err)
	}

	u, err := e.svc.Storage(ctx, e.peteSc, e.own)
	if err != nil || u.Used != 0 || u.Reserved != 60_000 || u.Quota != 100_000 {
		t.Fatalf("usage while streaming = %+v, %v", u, err)
	}
	second := &countingReader{r: bytes.NewReader(make([]byte, 50_000))}
	_, err = e.svc.Upload(ctx, e.peteSc, e.pete, e.own, attachments.EngagementFiles(), "second.bin", 50_000, second)
	var qe *attachments.QuotaError
	if !errors.As(err, &qe) || qe.Used != 60_000 || qe.Needed != 50_000 || qe.Quota != 100_000 {
		t.Fatalf("second upload: %v", err)
	}
	if second.read != 0 {
		t.Errorf("the refused upload's body was read (%d bytes)", second.read)
	}
	// Evidence counts against the same quota.
	f := e.finding(t, "Quota")
	if _, err := e.svc.UploadEvidence(ctx, e.peteSc, e.pete, e.own, f.ID, "e.txt", 50_000, &countingReader{r: bytes.NewReader(make([]byte, 50_000))}); !errors.As(err, &qe) {
		t.Errorf("evidence upload: %v", err)
	}

	close(first.release)
	if err := <-done; err != nil {
		t.Fatalf("first upload: %v", err)
	}
	if n := e.reservations(t); n != 0 {
		t.Errorf("%d reservations after the upload committed", n)
	}
	if n := len(e.blobs(t)); n != 1 {
		t.Errorf("%d blobs, want only the first upload's", n)
	}
	u, _ = e.svc.Storage(ctx, e.peteSc, e.own)
	if u.Used != 60_000 || u.Reserved != 0 {
		t.Errorf("usage after = %+v", u)
	}
}

// TestQuotaUnderConcurrentUploads: many uploads at once never store more
// than the quota, and the refused ones leave no blob, row or reservation.
func TestQuotaUnderConcurrentUploads(t *testing.T) {
	t.Parallel()

	e := newEnv(t, newVolume(t))
	e.withService(attachments.Options{Quota: 100_000})
	const n, size = 12, 30_000
	var wg sync.WaitGroup
	errs := make([]error, n)
	for i := range n {
		wg.Go(func() {
			_, errs[i] = e.svc.Upload(t.Context(), e.peteSc, e.pete, e.own, attachments.EngagementFiles(), "f.bin", size, bytes.NewReader(make([]byte, size)))
		})
	}
	wg.Wait()
	ok := 0
	for _, err := range errs {
		var qe *attachments.QuotaError
		switch {
		case err == nil:
			ok++
		case errors.As(err, &qe):
		default:
			t.Errorf("unexpected error: %v", err)
		}
	}
	if ok != 3 {
		t.Errorf("%d uploads stored, want exactly 3 (3 × 30,000 ≤ 100,000 < 4 × 30,000)", ok)
	}
	u, err := e.svc.Storage(t.Context(), e.peteSc, e.own)
	if err != nil || u.Used != int64(ok*size) || u.Used > u.Quota {
		t.Errorf("usage = %+v, %v", u, err)
	}
	if b := len(e.blobs(t)); b != ok {
		t.Errorf("%d blobs for %d stored files", b, ok)
	}
	if r := e.reservations(t); r != 0 {
		t.Errorf("%d reservations left", r)
	}
}

// TestQuotaCountsPreviews: an image whose preview does not fit is refused
// as a whole.
func TestQuotaCountsPreviews(t *testing.T) {
	t.Parallel()

	e := newEnv(t, newVolume(t))
	img := screenshot(t, 200, 200)
	// Room for the original, not for original and preview.
	e.withService(attachments.Options{Quota: int64(len(img)) + 10})
	f := e.finding(t, "Preview quota")
	_, err := e.svc.UploadEvidence(t.Context(), e.peteSc, e.pete, e.own, f.ID, "shot.png", int64(len(img)), bytes.NewReader(img))
	var qe *attachments.QuotaError
	if !errors.As(err, &qe) || qe.Needed <= int64(len(img)) {
		t.Fatalf("err = %v, want the quota error with the preview's size", err)
	}
	list, _ := e.svc.ListEvidence(t.Context(), e.peteSc, e.own, f.ID)
	if len(list) != 0 || len(e.blobs(t)) != 0 || e.reservations(t) != 0 {
		t.Errorf("left behind: %d evidence, %d blobs, %d reservations", len(list), len(e.blobs(t)), e.reservations(t))
	}
}

// TestExpiredReservationsStopCounting: a reservation left by a crashed
// upload frees its space when it expires and is swept later.
func TestExpiredReservationsStopCounting(t *testing.T) {
	t.Parallel()

	e := newEnv(t, newVolume(t))
	now := time.Now()
	var mu sync.Mutex
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	e.withService(attachments.Options{Quota: 100_000, UploadTimeout: time.Minute, Now: clock})

	// A crashed upload: reserved, never released.
	if _, err := e.db.ExecContext(t.Context(),
		"INSERT INTO upload_reservations (id, engagement_id, bytes, expires_at) VALUES (?, ?, ?, ?)",
		mustNewID(t), e.own, 90_000, now.UTC().Add(attachments.ReservationTTL(time.Minute))); err != nil {
		t.Fatal(err)
	}
	var qe *attachments.QuotaError
	if _, err := e.svc.Upload(t.Context(), e.peteSc, e.pete, e.own, attachments.EngagementFiles(), "a.bin", 20_000, bytes.NewReader(make([]byte, 20_000))); !errors.As(err, &qe) {
		t.Fatalf("while reserved: %v", err)
	}
	mu.Lock()
	now = now.Add(attachments.ReservationTTL(time.Minute) + time.Second)
	mu.Unlock()
	if _, err := e.svc.Upload(t.Context(), e.peteSc, e.pete, e.own, attachments.EngagementFiles(), "a.bin", 20_000, bytes.NewReader(make([]byte, 20_000))); err != nil {
		t.Fatalf("after expiry: %v", err)
	}
	n, err := e.svc.SweepReservations(t.Context())
	if err != nil || n < 1 || e.reservations(t) != 0 {
		t.Errorf("sweep removed %d, %v; %d left", n, err, e.reservations(t))
	}
}
