//go:build integration

package attachments_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/attachments"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/audit/audittest"
	"github.com/synt0x-lab/pentmax/internal/clients"
	"github.com/synt0x-lab/pentmax/internal/db/dbtest"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/engagements"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/storage"
	"github.com/synt0x-lab/pentmax/internal/storage/storagetest"
)

var (
	mysqlServer *dbtest.Server
	s3Server    *storagetest.Server
)

func TestMain(m *testing.M) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	srv, err := storagetest.Start(ctx)
	cancel()
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "storagetest: %v\n", err)
		os.Exit(1)
	}
	s3Server = srv
	code := dbtest.Main(m, &mysqlServer)
	stopCtx, stopCancel := context.WithTimeout(context.Background(), time.Minute)
	_ = srv.Terminate(stopCtx)
	stopCancel()
	os.Exit(code)
}

type env struct {
	svc         *attachments.Service
	engagements *engagements.Service
	backend     storage.Backend
	keys        *storage.Keyring
	keyMaterial []byte
	db          *sql.DB
	rec         audit.Auditor
	ada, pete   audit.Actor
	// all is the admin scope; peteSc and paulSc are pentesters' scopes.
	all, peteSc, paulSc policy.InternalScope
	// own is assigned to Pete (owner); Paul is not on it.
	own id.ID
}

// backends runs a test against both storage backends.
func backends(t *testing.T, fn func(t *testing.T, newBackend func(t *testing.T) storage.Backend)) {
	t.Run("volume", func(t *testing.T) {
		t.Parallel()
		fn(t, func(t *testing.T) storage.Backend {
			v, err := storage.OpenVolume(filepath.Join(t.TempDir(), "files"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = v.Close() })
			return v
		})
	})
	t.Run("s3", func(t *testing.T) {
		t.Parallel()
		fn(t, func(t *testing.T) storage.Backend {
			b, err := storage.OpenS3(s3Server.Config())
			if err != nil {
				t.Fatal(err)
			}
			return b
		})
	})
}

func newKeyring(t *testing.T) ([]byte, *storage.Keyring) {
	t.Helper()
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	ring, err := storage.NewKeyring(k)
	if err != nil {
		t.Fatal(err)
	}
	return k, ring
}

func newEnv(t *testing.T, backend storage.Backend) *env {
	t.Helper()
	pool := mysqlServer.AppDB(t)
	rec := audittest.New(t, pool, nil, nil)
	e := &env{
		engagements: engagements.New(engagements.Options{DB: pool, Audit: rec}),
		backend:     backend,
		db:          pool,
		rec:         rec,
	}
	e.keyMaterial, e.keys = newKeyring(t)
	e.svc = attachments.New(attachments.Options{DB: pool, Audit: rec, Keys: e.keys, Backend: backend, MaxBytes: 1 << 20})
	adaID := e.user(t, "ada@example.test", identity.RoleAdmin)
	peteID := e.user(t, "pete@example.test", identity.RolePentester)
	paulID := e.user(t, "paul@example.test", identity.RolePentester)
	e.ada = audit.Actor{UserID: adaID, Source: audit.SourceHTTP, ClientIP: "198.51.100.7"}
	e.pete = audit.Actor{UserID: peteID, Source: audit.SourceHTTP, ClientIP: "198.51.100.8"}
	e.all = scopeOf(t, adaID, identity.RoleAdmin)
	e.peteSc = scopeOf(t, peteID, identity.RolePentester)
	e.paulSc = scopeOf(t, paulID, identity.RolePentester)
	c, err := clients.New(clients.Options{DB: pool, Audit: rec}).Create(t.Context(), e.all, e.ada, clients.ClientInput{Name: "ACME Ltd"})
	if err != nil {
		t.Fatal(err)
	}
	g, err := e.engagements.Create(t.Context(), e.all, e.ada, engagements.NewEngagement{ClientID: c.ID, Name: "Web", OwnerID: peteID})
	if err != nil {
		t.Fatal(err)
	}
	e.own = g.ID
	return e
}

func scopeOf(t *testing.T, uid id.ID, role identity.Role) policy.InternalScope {
	t.Helper()
	sc, ok := policy.InternalScopeFor(identity.Principal{UserID: uid, Role: role, State: identity.StateFull})
	if !ok {
		t.Fatalf("no scope for %s", role)
	}
	return sc
}

func (e *env) user(t *testing.T, email string, role identity.Role) id.ID {
	t.Helper()
	uid, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.New(e.db).CreateUser(t.Context(), store.CreateUserParams{
		ID: uid, Email: email, DisplayName: strings.Split(email, "@")[0], Role: string(role),
	}); err != nil {
		t.Fatal(err)
	}
	return uid
}

func (e *env) upload(t *testing.T, sc policy.InternalScope, a audit.Actor, name string, data []byte) attachments.File {
	t.Helper()
	f, err := e.svc.Upload(t.Context(), sc, a, e.own, attachments.EngagementFiles(), name, int64(len(data)), bytes.NewReader(data))
	if err != nil {
		t.Fatalf("Upload(%s): %v", name, err)
	}
	return f
}

func (e *env) read(t *testing.T, sc policy.InternalScope, fid id.ID) ([]byte, error) {
	t.Helper()
	d, err := e.svc.Open(t.Context(), sc, e.pete, e.own, attachments.EngagementFiles(), fid)
	if err != nil {
		return nil, err
	}
	defer func() { _ = d.Close() }()
	return io.ReadAll(d)
}

func blobCount(t *testing.T, b storage.Backend) int {
	t.Helper()
	n := 0
	if err := b.List(t.Context(), time.Now().Add(-time.Hour), func(storage.Object) error { n++; return nil }); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestUploadDownloadDelete(t *testing.T) {
	t.Parallel()
	backends(t, func(t *testing.T, newBackend func(t *testing.T) storage.Backend) {
		e := newEnv(t, newBackend(t))
		data := make([]byte, 3*storage.SegmentSize+5)
		_, _ = rand.Read(data)
		png := append([]byte("\x89PNG\r\n\x1a\n"), data[:100]...)

		f := e.upload(t, e.peteSc, e.pete, "scan results.bin", data)
		sum := sha256.Sum256(data)
		if f.Filename != "scan results.bin" || f.Size != int64(len(data)) || !bytes.Equal(f.SHA256, sum[:]) ||
			f.UploadedBy != e.pete.UserID || f.UploaderName != "pete" || f.ContentType != "application/octet-stream" {
			t.Fatalf("Upload = %+v", f)
		}
		img := e.upload(t, e.all, e.ada, "shot.txt", png)
		if img.ContentType != "image/png" {
			t.Errorf("content type = %q, want image/png (sniffed, not from the name)", img.ContentType)
		}

		got, err := e.read(t, e.peteSc, f.ID)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("download: %d bytes, %v", len(got), err)
		}
		list, err := e.svc.List(t.Context(), e.peteSc, e.own, attachments.EngagementFiles())
		if err != nil || len(list) != 2 || list[0].ID != img.ID {
			t.Fatalf("List = %+v, %v", list, err)
		}
		if blobCount(t, e.backend) != 2 {
			t.Fatalf("backend holds %d blobs", blobCount(t, e.backend))
		}

		if err := e.svc.Delete(t.Context(), e.peteSc, e.pete, e.own, attachments.EngagementFiles(), f.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := e.read(t, e.peteSc, f.ID); !errors.Is(err, attachments.ErrNotFound) {
			t.Errorf("download after delete: %v", err)
		}
		if err := e.svc.Delete(t.Context(), e.peteSc, e.pete, e.own, attachments.EngagementFiles(), f.ID); !errors.Is(err, attachments.ErrNotFound) {
			t.Errorf("second delete: %v", err)
		}
		if n := blobCount(t, e.backend); n != 1 {
			t.Errorf("backend holds %d blobs after delete, want 1", n)
		}

		// Audit: IDs, size and type; never the file name.
		up, ok := audittest.Find(t, e.db, audit.ActionFileUpload, audit.OutcomeSuccess)
		if !ok || up.TargetID != e.own || up.Details["file_id"] != img.ID.String() || up.Details["content_type"] != "image/png" {
			t.Errorf("upload event = %+v", up)
		}
		if _, ok := audittest.Find(t, e.db, audit.ActionFileDownload, audit.OutcomeSuccess); !ok {
			t.Error("download not audited")
		}
		if del, ok := audittest.Find(t, e.db, audit.ActionFileDelete, audit.OutcomeSuccess); !ok || del.Details["file_id"] != f.ID.String() {
			t.Errorf("delete event = %+v", del)
		}
		for _, ev := range audittest.Events(t, e.db) {
			for _, v := range ev.Details {
				if strings.Contains(v, "scan results") || strings.Contains(v, "shot") {
					t.Errorf("file name in audit event %s", ev.Action)
				}
			}
		}
		audittest.Verify(t, e.db)
	})
}

func TestFilesOfForeignEngagementsDoNotExist(t *testing.T) {
	t.Parallel()
	backends(t, func(t *testing.T, newBackend func(t *testing.T) storage.Backend) {
		e := newEnv(t, newBackend(t))
		f := e.upload(t, e.peteSc, e.pete, "report.pdf", []byte("%PDF-1.7 test"))
		ctx := t.Context()
		paul := audit.Actor{UserID: e.paulSc.UserID, Source: audit.SourceHTTP}

		if _, err := e.svc.List(ctx, e.paulSc, e.own, attachments.EngagementFiles()); !errors.Is(err, attachments.ErrNotFound) {
			t.Errorf("List: %v", err)
		}
		if _, err := e.svc.Open(ctx, e.paulSc, paul, e.own, attachments.EngagementFiles(), f.ID); !errors.Is(err, attachments.ErrNotFound) {
			t.Errorf("Open: %v", err)
		}
		if err := e.svc.Delete(ctx, e.paulSc, paul, e.own, attachments.EngagementFiles(), f.ID); !errors.Is(err, attachments.ErrNotFound) {
			t.Errorf("Delete: %v", err)
		}
		before := blobCount(t, e.backend)
		if _, err := e.svc.Upload(ctx, e.paulSc, paul, e.own, attachments.EngagementFiles(), "x.txt", 3, strings.NewReader("abc")); !errors.Is(err, attachments.ErrNotFound) {
			t.Errorf("Upload: %v", err)
		}
		if blobCount(t, e.backend) != before {
			t.Error("a foreign upload reached the backend")
		}
		// A file ID under the wrong engagement does not exist either.
		other, err := id.New()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.svc.Open(ctx, e.all, e.ada, other, attachments.EngagementFiles(), f.ID); !errors.Is(err, attachments.ErrNotFound) {
			t.Errorf("Open under another engagement: %v", err)
		}
	})
}

func TestUploadRejectsBadInputWithoutLeftovers(t *testing.T) {
	t.Parallel()
	backends(t, func(t *testing.T, newBackend func(t *testing.T) storage.Backend) {
		e := newEnv(t, newBackend(t))
		ctx := t.Context()
		var fe *attachments.FieldError
		for _, name := range []string{
			"", " ", "../etc/passwd", `..\boot.ini`, "a/b", ".", "..", "evil" + string(rune(0x202e)) + "fdp.exe", "line\nbreak",
			strings.Repeat("n", attachments.MaxFilename+1),
		} {
			if _, err := e.svc.Upload(ctx, e.all, e.ada, e.own, attachments.EngagementFiles(), name, 1, strings.NewReader("x")); !errors.As(err, &fe) || fe.Field != "filename" {
				t.Errorf("name %q: %v", name, err)
			}
		}
		if _, err := e.svc.Upload(ctx, e.all, e.ada, e.own, attachments.EngagementFiles(), "big", 1<<20+1, strings.NewReader("x")); !errors.Is(err, attachments.ErrTooLarge) {
			t.Errorf("oversized: %v", err)
		}
		if _, err := e.svc.Upload(ctx, e.all, e.ada, e.own, attachments.EngagementFiles(), "short", 10, strings.NewReader("abc")); !errors.Is(err, attachments.ErrIncomplete) {
			t.Errorf("short body: %v", err)
		}
		if _, err := e.svc.Upload(ctx, e.all, e.ada, e.own, attachments.EngagementFiles(), "long", 3, strings.NewReader("abcdef")); !errors.Is(err, attachments.ErrIncomplete) {
			t.Errorf("long body: %v", err)
		}
		broken := io.MultiReader(strings.NewReader("abc"), errReader{})
		if _, err := e.svc.Upload(ctx, e.all, e.ada, e.own, attachments.EngagementFiles(), "broken", 10, broken); !errors.Is(err, attachments.ErrIncomplete) {
			t.Errorf("broken body: %v", err)
		}
		if n := blobCount(t, e.backend); n != 0 {
			t.Errorf("%d blobs left behind", n)
		}
		if list, _ := e.svc.List(ctx, e.all, e.own, attachments.EngagementFiles()); len(list) != 0 {
			t.Errorf("%d files recorded", len(list))
		}
		// An empty file is a file.
		f := e.upload(t, e.all, e.ada, "empty.txt", nil)
		if got, err := e.read(t, e.all, f.ID); err != nil || len(got) != 0 {
			t.Errorf("empty file: %d bytes, %v", len(got), err)
		}
	})
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("connection reset by peer") }

func TestDownloadFailsClosed(t *testing.T) {
	t.Parallel()
	backends(t, func(t *testing.T, newBackend func(t *testing.T) storage.Backend) {
		e := newEnv(t, newBackend(t))
		ctx := t.Context()
		data := make([]byte, 2*storage.SegmentSize)
		_, _ = rand.Read(data)
		f := e.upload(t, e.all, e.ada, "a.bin", data)
		g := e.upload(t, e.all, e.ada, "b.bin", data)

		// Wrong key ring: the configured key does not match the stored one.
		_, otherRing := newKeyring(t)
		other := attachments.New(attachments.Options{
			DB: e.db, Audit: audittest.New(t, e.db, nil, nil), Keys: otherRing,
			Backend: e.backend, MaxBytes: 1 << 20,
		})
		if _, err := other.Open(ctx, e.all, e.ada, e.own, attachments.EngagementFiles(), f.ID); !errors.Is(err, attachments.ErrUnavailable) {
			t.Errorf("unknown key: %v", err)
		}

		// Swapped blobs: g's ciphertext under f's name.
		key := func(fid id.ID) string { return strings.ReplaceAll(fid.String(), "-", "") }
		rc, err := e.backend.Get(ctx, key(g.ID))
		if err != nil {
			t.Fatal(err)
		}
		blobG, _ := io.ReadAll(rc)
		_ = rc.Close()
		if err := e.backend.Delete(ctx, key(f.ID)); err != nil {
			t.Fatal(err)
		}
		if err := e.backend.Put(ctx, key(f.ID), bytes.NewReader(blobG), int64(len(blobG))); err != nil {
			t.Fatal(err)
		}
		// The first segment is authenticated when the file is opened.
		if got, err := e.read(t, e.all, f.ID); !errors.Is(err, attachments.ErrUnavailable) || len(got) != 0 {
			t.Errorf("swapped blob: released %d bytes, err %v", len(got), err)
		}

		// Tampered blob: a flipped bit in the second segment.
		blobG[len(blobG)-100] ^= 1
		if err := e.backend.Delete(ctx, key(g.ID)); err != nil {
			t.Fatal(err)
		}
		if err := e.backend.Put(ctx, key(g.ID), bytes.NewReader(blobG), int64(len(blobG))); err != nil {
			t.Fatal(err)
		}
		if got, err := e.read(t, e.all, g.ID); !errors.Is(err, storage.ErrDecrypt) || len(got) > storage.SegmentSize {
			t.Errorf("tampered blob: released %d bytes, err %v", len(got), err)
		}

		// Lost blob.
		if err := e.backend.Delete(ctx, key(g.ID)); err != nil {
			t.Fatal(err)
		}
		if _, err := e.read(t, e.all, g.ID); !errors.Is(err, attachments.ErrUnavailable) {
			t.Errorf("lost blob: %v", err)
		}
	})
}

func TestSweepOrphansAndEngagementDeletion(t *testing.T) {
	t.Parallel()
	backends(t, func(t *testing.T, newBackend func(t *testing.T) storage.Backend) {
		e := newEnv(t, newBackend(t))
		ctx := t.Context()
		f := e.upload(t, e.all, e.ada, "keep.txt", []byte("keep"))
		oid, err := id.New()
		if err != nil {
			t.Fatal(err)
		}
		orphan := strings.ReplaceAll(oid.String(), "-", "")
		if err := e.backend.Put(ctx, orphan, strings.NewReader("junk"), 4); err != nil {
			t.Fatal(err)
		}

		// Within the grace period nothing is removed (an upload may be about
		// to commit).
		if n, err := e.svc.SweepOrphans(ctx, time.Now().Add(-time.Hour)); err != nil || n != 0 {
			t.Fatalf("sweep within grace: %d, %v", n, err)
		}
		if n, err := e.svc.SweepOrphans(ctx, time.Now().Add(time.Minute)); err != nil || n != 1 {
			t.Fatalf("sweep: %d, %v", n, err)
		}
		if _, err := e.read(t, e.all, f.ID); err != nil {
			t.Fatalf("referenced blob removed: %v", err)
		}

		// Deleting the engagement removes the metadata at once and the blob
		// with the next sweep.
		g, err := e.engagements.Get(ctx, e.all, e.own)
		if err != nil {
			t.Fatal(err)
		}
		if err := e.engagements.Delete(ctx, e.all, e.ada, e.own, g.Version); err != nil {
			t.Fatal(err)
		}
		if ev, ok := audittest.Find(t, e.db, audit.ActionEngagementDelete, audit.OutcomeSuccess); !ok || ev.Details["files_deleted"] != "1" {
			t.Errorf("engagement delete event = %+v", ev)
		}
		if n, err := e.svc.SweepOrphans(ctx, time.Now().Add(time.Minute)); err != nil || n != 1 {
			t.Fatalf("sweep after engagement deletion: %d, %v", n, err)
		}
		if n := blobCount(t, e.backend); n != 0 {
			t.Errorf("%d blobs left", n)
		}
	})
}

func TestRewrap(t *testing.T) {
	t.Parallel()

	v, err := storage.OpenVolume(filepath.Join(t.TempDir(), "files"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = v.Close() })
	e := newEnv(t, v)
	ctx := t.Context()
	files := make([]attachments.File, 0, 3)
	for i := range 3 {
		files = append(files, e.upload(t, e.all, e.ada, fmt.Sprintf("f%d.txt", i), fmt.Appendf(nil, "content %d", i)))
	}
	rec := audittest.New(t, e.db, nil, nil)
	cli := audit.Actor{Source: audit.SourceCLI}
	newKey := make([]byte, 32)
	_, _ = rand.Read(newKey)
	newOnly, err := storage.NewKeyring(newKey)
	if err != nil {
		t.Fatal(err)
	}
	svcNew := attachments.New(attachments.Options{DB: e.db, Audit: rec, Keys: newOnly, Backend: v, MaxBytes: 1 << 20})

	// A ring without the old key cannot rewrap: the rewrap stops instead of
	// skipping files.
	if _, err := svcNew.Rewrap(ctx, cli); !errors.Is(err, storage.ErrUnknownKey) {
		t.Fatalf("rewrap without the old key: %v", err)
	}

	rotated, err := storage.NewKeyring(e.keyMaterial, newKey)
	if err != nil {
		t.Fatal(err)
	}
	svc := attachments.New(attachments.Options{DB: e.db, Audit: rec, Keys: rotated, Backend: v, MaxBytes: 1 << 20})
	usage, err := svc.KeyUsage(ctx)
	if err != nil || len(usage) != 2 || usage[0].Files+usage[1].Files != 3 {
		t.Fatalf("KeyUsage before = %+v, %v", usage, err)
	}
	n, err := svc.Rewrap(ctx, cli)
	if err != nil || n != 3 {
		t.Fatalf("Rewrap = %d, %v", n, err)
	}
	if n, err := svc.Rewrap(ctx, cli); err != nil || n != 0 {
		t.Fatalf("second Rewrap = %d, %v", n, err)
	}
	usage, err = svc.KeyUsage(ctx)
	if err != nil || len(usage) != 1 || !usage[0].Current || usage[0].Files != 3 {
		t.Fatalf("KeyUsage after = %+v, %v", usage, err)
	}
	// Only the new key is needed now.
	for i, f := range files {
		d, err := svcNew.Open(ctx, e.all, e.ada, e.own, attachments.EngagementFiles(), f.ID)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(d)
		_ = d.Close()
		if err != nil || string(got) != fmt.Sprintf("content %d", i) {
			t.Errorf("file %d after rewrap: %q, %v", i, got, err)
		}
	}
	if ev, ok := audittest.Find(t, e.db, audit.ActionStorageRewrap, audit.OutcomeSuccess); !ok || ev.Details["files"] != "3" ||
		ev.Details["key_id"] != storage.KeyID(newKey) {
		t.Errorf("rewrap event = %+v", ev)
	}
}
