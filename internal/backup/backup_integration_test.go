//go:build integration

package backup_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/synt0x-lab/pentmax/internal/attachments"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/audit/audittest"
	"github.com/synt0x-lab/pentmax/internal/backup"
	"github.com/synt0x-lab/pentmax/internal/clients"
	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/db"
	"github.com/synt0x-lab/pentmax/internal/db/dbtest"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/engagements"
	"github.com/synt0x-lab/pentmax/internal/findings"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/lifecycle"
	"github.com/synt0x-lab/pentmax/internal/mfa"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/scope"
	"github.com/synt0x-lab/pentmax/internal/storage"
	"github.com/synt0x-lab/pentmax/internal/storage/storagetest"
	"github.com/synt0x-lab/pentmax/internal/templates"
	"github.com/synt0x-lab/pentmax/internal/vault"
)

var (
	mysqlServer *dbtest.Server
	// s3Server holds the source files of the drill: a backup reads object
	// storage as well as a volume.
	s3Server *storagetest.Server
)

func TestMain(m *testing.M) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	srv, err := storagetest.Start(ctx)
	cancel()
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "storagetest: starting S3 gateway: %v\n", err)
		os.Exit(1)
	}
	s3Server = srv
	code := dbtest.Main(m, &mysqlServer)
	stopCtx, stopCancel := context.WithTimeout(context.Background(), time.Minute)
	_ = srv.Terminate(stopCtx)
	stopCancel()
	os.Exit(code)
}

var discard = slog.New(slog.NewTextHandler(io.Discard, nil))

// rings are the key rings of an installation.
type rings struct {
	audit   *audit.Keyring
	storage *storage.Keyring
	mfa     *mfa.Keyring
	vault   *vault.Keyring
}

func newRings(t *testing.T) rings {
	t.Helper()
	key := func() []byte {
		k := make([]byte, 32)
		_, _ = rand.Read(k)
		return k
	}
	st, err := storage.NewKeyring(key())
	if err != nil {
		t.Fatal(err)
	}
	m, err := mfa.NewKeyring(key())
	if err != nil {
		t.Fatal(err)
	}
	v, err := vault.NewKeyring(key())
	if err != nil {
		t.Fatal(err)
	}
	return rings{audit: audittest.Keyring(t), storage: st, mfa: m, vault: v}
}

func (r rings) restore() map[string]backup.KeyRing {
	return map[string]backup.KeyRing{backup.RingStorage: r.storage, backup.RingMFA: r.mfa, backup.RingVault: r.vault}
}

// source is an installation with content of every kind that has a key, a
// blob or a seeded row.
type source struct {
	app          *sql.DB
	files, tmpls storage.Backend
	keys         rings
	attachments  *attachments.Service
	sc           policy.InternalScope
	actor        audit.Actor
	eid          id.ID
	fileIDs      []id.ID
	contents     [][]byte
}

func volume(t *testing.T, name string) *storage.Volume {
	t.Helper()
	v, err := storage.OpenVolume(filepath.Join(t.TempDir(), name))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = v.Close() })
	return v
}

// s3Backend returns an S3 backend under a fresh prefix of the gateway.
func s3Backend(t *testing.T) storage.Backend {
	t.Helper()
	cfg := s3Server.Config()
	cfg.Prefix = "t" + strings.ReplaceAll(t.Name(), "/", "-") + "-" + rand.Text()[:8] + "/"
	b, err := storage.OpenS3(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func newSource(t *testing.T, files storage.Backend) *source {
	t.Helper()
	ctx := t.Context()
	pool := mysqlServer.AppDB(t)
	s := &source{app: pool, files: files, tmpls: volume(t, "templates"), keys: newRings(t)}
	rec := audit.New(audit.Options{DB: pool, Keys: s.keys.audit, Log: discard})
	if _, err := db.EnsureInstance(ctx, store.New(pool)); err != nil {
		t.Fatal(err)
	}

	user := func(email string, role identity.Role) id.ID {
		uid, err := id.New()
		if err != nil {
			t.Fatal(err)
		}
		if err := store.New(pool).CreateUser(ctx, store.CreateUserParams{
			ID: uid, Email: email, DisplayName: strings.Split(email, "@")[0], Role: string(role),
		}); err != nil {
			t.Fatal(err)
		}
		return uid
	}
	adaID := user("ada@example.test", identity.RoleAdmin)
	peteID := user("pete@example.test", identity.RolePentester)
	sc, ok := policy.InternalScopeFor(identity.Principal{UserID: adaID, Role: identity.RoleAdmin, State: identity.StateFull})
	if !ok {
		t.Fatal("no admin scope")
	}
	s.sc, s.actor = sc, audit.Actor{UserID: adaID, Source: audit.SourceHTTP, ClientIP: "198.51.100.7"}

	// A second factor sealed under the MFA ring (only its key ID matters).
	if _, err := pool.ExecContext(ctx,
		"INSERT INTO mfa_totp (user_id, key_id, secret_sealed, last_step, created_at) VALUES (?, ?, ?, 0, UTC_TIMESTAMP(6))",
		peteID, s.keys.mfa.CurrentKeyID(), make([]byte, 48)); err != nil {
		t.Fatal(err)
	}

	cl, err := clients.New(clients.Options{DB: pool, Audit: rec}).Create(ctx, sc, s.actor, clients.ClientInput{Name: "ACME Ltd", Notes: "Ünïcödé & <b>notes</b>"})
	if err != nil {
		t.Fatal(err)
	}
	g, err := engagements.New(engagements.Options{DB: pool, Audit: rec}).Create(ctx, sc, s.actor, engagements.NewEngagement{
		ClientID: cl.ID, Name: "Web", Description: "Internal app", OwnerID: peteID,
	})
	if err != nil {
		t.Fatal(err)
	}
	s.eid = g.ID
	if _, err := scope.New(scope.Options{DB: pool, Audit: rec}).Create(ctx, sc, s.actor, g.ID, scope.Input{Type: "ip", Value: "10.0.0.1", InScope: true}); err != nil {
		t.Fatal(err)
	}
	fs := findings.New(findings.Options{DB: pool, Audit: rec, Keys: s.keys.audit})
	f, err := fs.Create(ctx, sc, s.actor, g.ID, findings.Input{
		Title: "Stored XSS", Severity: "high", Description: "Line one\n\n```js\nalert(1)\n```\n",
		Assets:      []findings.AssetInput{{Type: "ip", Value: "10.0.0.2"}},
		Acknowledge: []string{"asset.not_in_scope@0"}, Reason: "Sister host",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fs.AddComment(ctx, sc, s.actor, g.ID, f.ID, "Confirmed."); err != nil {
		t.Fatal(err)
	}

	s.attachments = attachments.New(attachments.Options{DB: pool, Audit: rec, Keys: s.keys.storage, Backend: files, MaxBytes: 4 << 20, Quota: 64 << 20})
	for i, size := range []int{3, storage.SegmentSize + 17, 0} {
		content := make([]byte, size)
		_, _ = rand.Read(content)
		file, err := s.attachments.Upload(ctx, sc, s.actor, g.ID, attachments.EngagementFiles(), fmt.Sprintf("f%d.bin", i), int64(size), bytes.NewReader(content))
		if err != nil {
			t.Fatal(err)
		}
		s.fileIDs = append(s.fileIDs, file.ID)
		s.contents = append(s.contents, content)
	}

	life := lifecycle.New(lifecycle.Options{DB: pool, Audit: rec, Keys: s.keys.audit, Blobs: s.attachments})
	cur, err := engagements.New(engagements.Options{DB: pool, Audit: rec}).Get(ctx, sc, g.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := life.Transition(ctx, sc, s.actor, g.ID, cur.Version, lifecycle.TransitionInput{To: string(lifecycle.Scoping)}); err != nil {
		t.Fatal(err)
	}
	secret := config.NewSecret("hunter2-but-longer")
	if _, err := vault.New(vault.Options{DB: pool, Audit: rec, Keys: s.keys.vault}).Create(ctx, sc, s.actor, g.ID, vault.Input{
		Label: "Admin login", Kind: "password", Username: "root", Secret: &secret,
	}); err != nil {
		t.Fatal(err)
	}

	tmpl := templates.New(templates.Options{DB: pool, Audit: rec, Store: s.tmpls, MaxBytes: 64 << 20, Locales: []string{"en"}, Log: discard})
	if err := tmpl.InstallBuiltins(ctx); err != nil {
		t.Fatal(err)
	}
	return s
}

// target is an empty schema with empty stores, as a restore needs them.
type target struct {
	cfg          config.Database
	mig          *sql.DB
	files, tmpls storage.Backend
}

func newTarget(t *testing.T) *target {
	t.Helper()
	cfg := mysqlServer.Database(t)
	mig, err := db.Open(t.Context(), cfg, db.RoleMigrate, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mig.Close() })
	return &target{cfg: cfg, mig: mig, files: volume(t, "restored-files"), tmpls: volume(t, "restored-templates")}
}

func newIdentity(t *testing.T) *age.X25519Identity {
	t.Helper()
	k, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// create writes an archive of s to a file and returns its path.
func create(t *testing.T, s *source, recipients ...age.Recipient) (string, backup.Result) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "backup.age")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	res, err := backup.Create(t.Context(), backup.Options{
		DB: s.app, Files: s.files, Templates: s.tmpls, AuditKeys: s.keys.audit, Recipients: recipients, Version: "test",
	}, f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	return path, res
}

func opener(path string) func() (io.ReadCloser, error) {
	return func() (io.ReadCloser, error) { return os.Open(path) }
}

func restoreOptions(tg *target, keys rings, path string, ids ...age.Identity) backup.RestoreOptions {
	return backup.RestoreOptions{
		DB: tg.mig, DBName: tg.cfg.Name, Files: tg.files, Templates: tg.tmpls, Identities: ids,
		AuditKeys: keys.audit, Rings: keys.restore(), Open: opener(path), Log: discard,
	}
}

// TestBackupAndRestore is the restore drill: a backup of an
// installation restored into an empty schema and empty stores gives back
// every copied row and every blob, the audit chain verifies and gains a
// backup.restore event, stored files decrypt with the storage keys, and the
// short-lived tables stay empty.
func TestBackupAndRestore(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	src := newSource(t, s3Backend(t))
	// Some volume for the throughput the RTO estimate is based on.
	const bulk, bulkSize = 24, 1 << 20
	for i := range bulk {
		content := make([]byte, bulkSize)
		_, _ = rand.Read(content)
		if _, err := src.attachments.Upload(ctx, src.sc, src.actor, src.eid, attachments.EngagementFiles(),
			fmt.Sprintf("bulk%d.bin", i), bulkSize, bytes.NewReader(content)); err != nil {
			t.Fatal(err)
		}
	}
	k := newIdentity(t)
	createStart := time.Now()
	path, res := create(t, src, k.Recipient())
	t.Logf("backup: %d rows, %d files (%d bytes), archive %d bytes in %s",
		res.Rows, res.Files, res.FileBytes, res.ArchiveBytes, time.Since(createStart).Round(time.Millisecond))
	before := dumpDB(t, src.app)

	if res.Files != 3+bulk || res.Templates < 2 || len(res.Missing) != 0 || res.Rows == 0 || res.ArchiveBytes < bulk*bulkSize {
		t.Fatalf("result = %+v", res)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	sum, err := backup.Verify(ctx, f, []age.Identity{k}, src.keys.audit)
	_ = f.Close()
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	m := sum.Manifest
	if m.InstanceID == "" || m.SchemaVersion != res.SchemaVersion || sum.End.Files != 3+bulk ||
		!slices.Equal(m.KeyIDs[backup.RingStorage], []string{src.keys.storage.CurrentKeyID()}) ||
		!slices.Equal(m.KeyIDs[backup.RingMFA], []string{src.keys.mfa.CurrentKeyID()}) ||
		!slices.Equal(m.KeyIDs[backup.RingVault], []string{src.keys.vault.CurrentKeyID()}) ||
		!slices.Equal(m.KeyIDs[backup.RingAudit], []string{src.keys.audit.CurrentKeyID()}) {
		t.Fatalf("summary = %+v", sum)
	}
	if fmt.Sprintf("%x", res.ArchiveSHA256) != sum.Digest || res.ArchiveBytes != sum.Bytes {
		t.Errorf("archive digest %x/%d, verify read %s/%d", res.ArchiveSHA256, res.ArchiveBytes, sum.Digest, sum.Bytes)
	}

	tg := newTarget(t)
	opts := restoreOptions(tg, src.keys, path, k)
	start := time.Now()
	last := start
	opts.Progress = func(step string) {
		now := time.Now()
		t.Logf("restore step %q starts after %s (previous step %s)", step, now.Sub(start).Round(time.Millisecond), now.Sub(last).Round(time.Millisecond))
		last = now
	}
	out, err := backup.Restore(ctx, opts)
	if err != nil {
		t.Fatalf("restore: %v", err)
	}
	elapsed := time.Since(start)
	t.Logf("restore drill: %d rows, %d archive bytes in %s (last step %s)", out.Rows, res.ArchiveBytes,
		elapsed.Round(time.Millisecond), time.Since(last).Round(time.Millisecond))
	// RTO (4 hours) on this sample: far below; the
	// deployment guide extrapolates from the logged throughput.
	if elapsed > 10*time.Minute {
		t.Errorf("restoring %d bytes took %s", res.ArchiveBytes, elapsed)
	}
	if out.Rows != res.Rows || out.FromVersion != res.SchemaVersion || out.ToVersion != res.SchemaVersion {
		t.Errorf("restore result = %+v", out)
	}

	app, err := db.Open(ctx, tg.cfg, db.RoleApp, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = app.Close() }()
	if err := db.CheckSchema(ctx, app); err != nil {
		t.Fatalf("restored schema: %v", err)
	}
	after := dumpDB(t, app)
	for table, rows := range before {
		got := after[table]
		switch table {
		case "audit_events":
			// The restore appends its own event.
			kept := 0
			for _, r := range rows {
				if slices.Contains(got, r) {
					kept++
				}
			}
			if len(got) != len(rows)+1 || kept != len(rows) {
				t.Errorf("audit_events: %d rows restored, %d of the %d copied among them; want all plus one", len(got), kept, len(rows))
			}
		case "audit_chain_head":
			// Moved on by that event.
		case "sessions", "signin_unknown_attempts", "webauthn_challenges", "mfa_totp_enrolments", "upload_reservations":
			if len(got) != 0 {
				t.Errorf("%s: %d rows restored, want none", table, len(got))
			}
		default:
			if !slices.Equal(got, rows) {
				t.Errorf("%s differs after the restore:\n got %q\nwant %q", table, got, rows)
			}
		}
	}
	ev, ok := audittest.Find(t, app, audit.ActionBackupRestore, audit.OutcomeSuccess)
	if !ok || ev.Details["chain"] != res.Chain || ev.Details["instance_id"] != m.InstanceID || ev.Source != audit.SourceCLI {
		t.Errorf("restore event = %+v", ev)
	}
	if r := audittest.Verify(t, app); r.Events != out.AuditEvents+1 {
		t.Errorf("audit events after the restore = %d, want %d", r.Events, out.AuditEvents+1)
	}

	// Blobs: byte for byte, and usable with the same storage keys.
	if want, got := listBlobs(t, src.files), listBlobs(t, tg.files); !equalBlobs(t, src.files, tg.files, want, got) {
		t.Errorf("file blobs differ")
	}
	if want, got := listBlobs(t, src.tmpls), listBlobs(t, tg.tmpls); !equalBlobs(t, src.tmpls, tg.tmpls, want, got) {
		t.Errorf("template blobs differ")
	}
	restored := attachments.New(attachments.Options{
		DB: app, Audit: audit.New(audit.Options{DB: app, Keys: src.keys.audit, Log: discard}),
		Keys: src.keys.storage, Backend: tg.files, MaxBytes: 4 << 20,
	})
	for i, fid := range src.fileIDs {
		d, err := restored.Open(ctx, src.sc, src.actor, src.eid, attachments.EngagementFiles(), fid)
		if err != nil {
			t.Fatalf("opening restored file %d: %v", i, err)
		}
		got, err := io.ReadAll(d)
		_ = d.Close()
		if err != nil || !bytes.Equal(got, src.contents[i]) {
			t.Errorf("restored file %d: %d bytes, %v", i, len(got), err)
		}
	}
}

// TestRestoreRefusesBeforeWriting covers the checks that run before the
// first write: a target that holds data, keys the configuration lacks, an
// archive of another installation, a damaged archive and the wrong
// identity. None of them may leave a table or a blob behind.
func TestRestoreRefusesBeforeWriting(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	src := newSource(t, volume(t, "files"))
	k := newIdentity(t)
	path, _ := create(t, src, k.Recipient())

	untouched := func(t *testing.T, tg *target, tables int) {
		t.Helper()
		var n int
		if err := tg.mig.QueryRowContext(ctx, `SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE()`).Scan(&n); err != nil || n != tables {
			t.Errorf("%d tables in the target (%v), want %d", n, err, tables)
		}
		if n := len(listBlobs(t, tg.files)) + len(listBlobs(t, tg.tmpls)); n != 0 {
			t.Errorf("%d blobs in the target stores", n)
		}
	}

	t.Run("migrated schema", func(t *testing.T) {
		t.Parallel()
		tg := newTarget(t)
		m, err := db.NewMigrator(tg.mig, tg.cfg.Name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := m.Up(ctx); err != nil {
			t.Fatal(err)
		}
		var before int
		_ = tg.mig.QueryRowContext(ctx, `SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE()`).Scan(&before)
		if _, err := backup.Restore(ctx, restoreOptions(tg, src.keys, path, k)); !errors.Is(err, backup.ErrNotEmpty) {
			t.Fatalf("restore into a migrated schema: %v", err)
		}
		untouched(t, tg, before)
	})
	t.Run("blobs in the file store", func(t *testing.T) {
		t.Parallel()
		tg := newTarget(t)
		if err := tg.files.Put(ctx, strings.Repeat("ab", 16), strings.NewReader("x"), 1); err != nil {
			t.Fatal(err)
		}
		if _, err := backup.Restore(ctx, restoreOptions(tg, src.keys, path, k)); !errors.Is(err, backup.ErrNotEmpty) {
			t.Fatalf("restore into a used store: %v", err)
		}
	})
	t.Run("missing keys", func(t *testing.T) {
		t.Parallel()
		tg := newTarget(t)
		other := newRings(t)
		other.audit = src.keys.audit
		_, err := backup.Restore(ctx, restoreOptions(tg, other, path, k))
		for _, want := range []string{"storage " + src.keys.storage.CurrentKeyID(), "mfa " + src.keys.mfa.CurrentKeyID(), "vault " + src.keys.vault.CurrentKeyID()} {
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("restore without the keys: %v, want it to name %q", err, want)
			}
		}
		untouched(t, tg, 0)
	})
	t.Run("other installation", func(t *testing.T) {
		t.Parallel()
		tg := newTarget(t)
		keys := src.keys
		k2, err := audit.NewKeyring([]byte("Qw8Er4Ty6Ui2Op0As5Df7Gh1Jk3Lz9Xc")) // Test fixture. gitleaks:allow
		if err != nil {
			t.Fatal(err)
		}
		keys.audit = k2
		_, err = backup.Restore(ctx, restoreOptions(tg, keys, path, k))
		if !backup.IsArchiveError(err) || !strings.Contains(err.Error(), "MAC") {
			t.Fatalf("restore with other audit keys: %v", err)
		}
		untouched(t, tg, 0)
	})
	t.Run("damaged archive", func(t *testing.T) {
		t.Parallel()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, at := range []int{len(b) / 2, len(b) - 1} {
			damaged := bytes.Clone(b)
			damaged[at] ^= 0x01
			p := filepath.Join(t.TempDir(), "damaged.age")
			if err := os.WriteFile(p, damaged, 0o600); err != nil { //nolint:gosec // G703: a test directory.
				t.Fatal(err)
			}
			tg := newTarget(t)
			if _, err := backup.Restore(ctx, restoreOptions(tg, src.keys, p, k)); !backup.IsArchiveError(err) {
				t.Errorf("restore of an archive damaged at %d/%d: %v", at, len(b), err)
			}
			untouched(t, tg, 0)
		}
		// Truncated.
		p := filepath.Join(t.TempDir(), "short.age")
		if err := os.WriteFile(p, b[:len(b)-200], 0o600); err != nil { //nolint:gosec // G703: a test directory.
			t.Fatal(err)
		}
		tg := newTarget(t)
		if _, err := backup.Restore(ctx, restoreOptions(tg, src.keys, p, k)); !backup.IsArchiveError(err) {
			t.Errorf("restore of a truncated archive: %v", err)
		}
		untouched(t, tg, 0)
	})
	t.Run("wrong identity", func(t *testing.T) {
		t.Parallel()
		tg := newTarget(t)
		if _, err := backup.Restore(ctx, restoreOptions(tg, src.keys, path, newIdentity(t))); !backup.IsArchiveError(err) {
			t.Fatalf("restore with the wrong identity: %v", err)
		}
		untouched(t, tg, 0)
	})
	t.Run("archive replaced between the passes", func(t *testing.T) {
		t.Parallel()
		// A second, equally authentic archive swapped in after the
		// verification must not be loaded.
		other, _ := create(t, src, k.Recipient())
		tg := newTarget(t)
		opts := restoreOptions(tg, src.keys, path, k)
		calls := 0
		opts.Open = func() (io.ReadCloser, error) {
			calls++
			if calls == 1 {
				return os.Open(path)
			}
			return os.Open(other)
		}
		var ce *backup.ChangedError
		if _, err := backup.Restore(ctx, opts); !errors.As(err, &ce) {
			t.Fatalf("restore of a swapped archive: %v", err)
		}
		if n := len(listBlobs(t, tg.files)) + len(listBlobs(t, tg.tmpls)); n != 0 {
			t.Errorf("%d blobs left after a swapped archive", n)
		}
	})
}

// TestMissingBlobsAreListed: a blob gone from the storage (here deleted
// behind the application's back) does not stop the backup; it is listed,
// verified as missing and restored as a row without content.
func TestMissingBlobsAreListed(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	src := newSource(t, volume(t, "files"))
	gone := fmt.Sprintf("%x", src.fileIDs[1][:])
	if err := src.files.Delete(ctx, gone); err != nil {
		t.Fatal(err)
	}
	k := newIdentity(t)
	path, res := create(t, src, k.Recipient())
	if !slices.Equal(res.Missing, []string{"files/" + gone}) || res.Files != 2 {
		t.Fatalf("missing = %v, files = %d", res.Missing, res.Files)
	}
	tg := newTarget(t)
	out, err := backup.Restore(ctx, restoreOptions(tg, src.keys, path, k))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(out.Summary.End.Missing, res.Missing) || len(listBlobs(t, tg.files)) != 2 {
		t.Errorf("restored with missing %v and %d blobs", out.Summary.End.Missing, len(listBlobs(t, tg.files)))
	}
}

// TestRecordAndMonitor: a recorded backup is what the admin status shows,
// with its backup.create event; the monitor calls it overdue after
// backup.max_age, and an installation without backups once it is older.
func TestRecordAndMonitor(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	src := newSource(t, volume(t, "files"))
	now := time.Now().UTC()
	mon := backup.NewMonitor(backup.MonitorOptions{DB: src.app, MaxAge: 26 * time.Hour, Log: discard, Now: func() time.Time { return now }})
	st, err := mon.Status(ctx)
	if err != nil || st.Last != nil || st.Overdue {
		t.Fatalf("status of a new installation = %+v, %v", st, err)
	}
	now = now.Add(27 * time.Hour)
	if st, err := mon.Status(ctx); err != nil || !st.Overdue {
		t.Fatalf("status of an installation never backed up for 27h = %+v, %v", st, err)
	}

	k := newIdentity(t)
	_, res := create(t, src, k.Recipient())
	rec := audit.New(audit.Options{DB: src.app, Keys: src.keys.audit, Log: discard})
	runID, err := backup.Record(ctx, rec, audit.Actor{Source: audit.SourceCLI}, res)
	if err != nil {
		t.Fatal(err)
	}
	now = res.FinishedAt.Add(time.Hour)
	st, err = mon.Status(ctx)
	if err != nil || st.Last == nil || st.Overdue || st.Last.ID != runID || st.Last.Files != res.Files+res.Templates ||
		st.Last.Rows != res.Rows || st.Last.ArchiveSHA256 != fmt.Sprintf("%x", res.ArchiveSHA256) || !st.Last.SnapshotAt.Equal(res.SnapshotAt.Truncate(time.Microsecond)) {
		t.Fatalf("status after a backup = %+v (%+v), %v", st, st.Last, err)
	}
	now = res.FinishedAt.Add(27 * time.Hour)
	if st, err := mon.Status(ctx); err != nil || !st.Overdue {
		t.Errorf("status 27h after the last backup = %+v, %v", st, err)
	}
	ev, ok := audittest.Find(t, src.app, audit.ActionBackupCreate, audit.OutcomeSuccess)
	if !ok || ev.TargetID != runID || ev.Details["archive_sha256"] != fmt.Sprintf("%x", res.ArchiveSHA256) || ev.Source != audit.SourceCLI {
		t.Errorf("backup.create event = %+v", ev)
	}
	audittest.Verify(t, src.app)
}

// dumpDB reads every table but goose's, rows rendered as text and sorted.
func dumpDB(t *testing.T, pool *sql.DB) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	for _, n := range tableNames(t, pool) {
		out[n] = dumpRows(t, pool, n)
	}
	return out
}

func tableNames(t *testing.T, pool *sql.DB) []string {
	t.Helper()
	rows, err := pool.QueryContext(t.Context(), `SELECT TABLE_NAME FROM information_schema.TABLES
WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME <> 'goose_db_version'`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var names []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		names = append(names, n)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return names
}

func dumpRows(t *testing.T, pool *sql.DB, table string) []string {
	t.Helper()
	r, err := pool.QueryContext(t.Context(), "SELECT * FROM `"+table+"`") //nolint:gosec // G202: names from the information schema.
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	cols, err := r.Columns()
	if err != nil {
		t.Fatal(err)
	}
	vals := make([]any, len(cols))
	ptrs := make([]any, len(cols))
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	var lines []string
	for r.Next() {
		if err := r.Scan(ptrs...); err != nil {
			t.Fatal(err)
		}
		var b strings.Builder
		for i, v := range vals {
			switch x := v.(type) {
			case []byte:
				fmt.Fprintf(&b, "%s=%x|", cols[i], x)
			case time.Time:
				fmt.Fprintf(&b, "%s=%s|", cols[i], x.UTC().Format(time.RFC3339Nano))
			default:
				fmt.Fprintf(&b, "%s=%v|", cols[i], x)
			}
		}
		lines = append(lines, b.String())
	}
	if err := r.Err(); err != nil {
		t.Fatal(err)
	}
	sort.Strings(lines)
	return lines
}

func listBlobs(t *testing.T, b storage.Backend) []string {
	t.Helper()
	var keys []string
	if err := b.List(t.Context(), time.Time{}, func(o storage.Object) error {
		keys = append(keys, o.Key)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	sort.Strings(keys)
	return keys
}

func equalBlobs(t *testing.T, a, b storage.Backend, ka, kb []string) bool {
	t.Helper()
	if !slices.Equal(ka, kb) || len(ka) == 0 {
		t.Logf("blob names differ: %v vs %v", ka, kb)
		return false
	}
	read := func(s storage.Backend, k string) []byte {
		rc, err := s.Get(t.Context(), k)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rc.Close() }()
		b, err := io.ReadAll(rc)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for _, k := range ka {
		if !bytes.Equal(read(a, k), read(b, k)) {
			t.Logf("blob %s differs", k)
			return false
		}
	}
	return true
}
