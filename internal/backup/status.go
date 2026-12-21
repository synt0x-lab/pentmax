package backup

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"time"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
)

// Record stores a finished backup and its backup.create event in one
// transaction and returns the run's ID.
func Record(ctx context.Context, a audit.Auditor, actor audit.Actor, r Result) (id.ID, error) {
	runID, err := id.New()
	if err != nil {
		return id.ID{}, err
	}
	err = a.Atomic(ctx, func(tx *sql.Tx, record func(audit.Event)) error {
		err := store.New(tx).CreateBackupRun(ctx, store.CreateBackupRunParams{
			ID: runID, SnapshotAt: r.SnapshotAt, FinishedAt: r.FinishedAt,
			SchemaVersion: uint64(r.SchemaVersion), ArchiveBytes: uint64(r.ArchiveBytes), //nolint:gosec // G115: never negative.
			ArchiveSha256: r.ArchiveSHA256[:], Tables: uint32(r.Tables), RowCount: uint64(r.Rows), //nolint:gosec // G115: bounded counts.
			Files: uint32(r.Files + r.Templates), FileBytes: uint64(r.FileBytes + r.TemplateBytes), //nolint:gosec // G115: bounded counts.
			MissingFiles: uint32(len(r.Missing)), //nolint:gosec // G115: at most maxMissing.
		})
		if err != nil {
			return fmt.Errorf("recording the backup: %w", err)
		}
		record(actor.Event(audit.ActionBackupCreate, audit.OutcomeSuccess, runID, map[string]string{
			"snapshot_at":    r.SnapshotAt.Format(time.RFC3339Nano),
			"schema_version": strconv.FormatInt(r.SchemaVersion, 10),
			"tables":         strconv.Itoa(r.Tables), "rows": strconv.FormatInt(r.Rows, 10),
			"files": strconv.Itoa(r.Files), "templates": strconv.Itoa(r.Templates),
			"missing_files":  strconv.Itoa(len(r.Missing)),
			"archive_bytes":  strconv.FormatInt(r.ArchiveBytes, 10),
			"archive_sha256": hex.EncodeToString(r.ArchiveSHA256[:]),
		}))
		return nil
	})
	return runID, err
}

// Run is a recorded backup.
type Run struct {
	ID                     id.ID
	SnapshotAt, FinishedAt time.Time
	SchemaVersion          int64
	ArchiveBytes           int64
	ArchiveSHA256          string
	Tables                 int
	Rows                   int64
	Files                  int
	FileBytes              int64
	MissingFiles           int
}

// Status is what the admin page shows.
type Status struct {
	// Last is the newest recorded backup, nil when there is none.
	Last *Run
	// MaxAge is backup.max_age; 0 means no warning.
	MaxAge time.Duration
	// Overdue is true when MaxAge is set and the newest backup is older,
	// or there is none although the installation is older than MaxAge.
	Overdue   bool
	CheckedAt time.Time
}

// CheckInterval is how often the server checks the age of the last backup.
const CheckInterval = time.Hour

// MonitorOptions are the dependencies of a Monitor.
type MonitorOptions struct {
	// DB is the application pool.
	DB     *sql.DB
	MaxAge time.Duration
	Log    *slog.Logger
	// Now defaults to time.Now.
	Now func() time.Time
}

// Monitor reports the last backup and warns when backups stop.
type Monitor struct {
	o MonitorOptions
}

// NewMonitor returns a Monitor.
func NewMonitor(o MonitorOptions) *Monitor {
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Monitor{o: o}
}

// Status reads the newest backup.
func (m *Monitor) Status(ctx context.Context) (Status, error) {
	now := m.o.Now().UTC()
	st := Status{MaxAge: m.o.MaxAge, CheckedAt: now}
	q := store.New(m.o.DB)
	r, err := q.GetLatestBackupRun(ctx)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		if m.o.MaxAge > 0 {
			inst, err := q.GetInstance(ctx)
			switch {
			case errors.Is(err, sql.ErrNoRows):
			case err != nil:
				return Status{}, fmt.Errorf("reading the instance identity: %w", err)
			default:
				st.Overdue = now.Sub(inst.CreatedAt) > m.o.MaxAge
			}
		}
		return st, nil
	case err != nil:
		return Status{}, fmt.Errorf("reading the last backup: %w", err)
	}
	st.Last = &Run{
		ID: r.ID, SnapshotAt: r.SnapshotAt.UTC(), FinishedAt: r.FinishedAt.UTC(),
		SchemaVersion: int64(r.SchemaVersion), ArchiveBytes: int64(r.ArchiveBytes), //nolint:gosec // G115: written from int64 values.
		ArchiveSHA256: hex.EncodeToString(r.ArchiveSha256), Tables: int(r.Tables),
		Rows: int64(r.RowCount), Files: int(r.Files), FileBytes: int64(r.FileBytes), //nolint:gosec // G115: written from int64 values.
		MissingFiles: int(r.MissingFiles),
	}
	st.Overdue = m.o.MaxAge > 0 && now.Sub(st.Last.FinishedAt) > m.o.MaxAge
	return st, nil
}

// Check logs a warning while backups are overdue and when the last backup
// missed blobs; it returns the status it read.
func (m *Monitor) Check(ctx context.Context) (Status, error) {
	st, err := m.Status(ctx)
	if err != nil {
		m.o.Log.ErrorContext(ctx, "backup status could not be read", slog.String("error", err.Error()))
		return st, err
	}
	switch {
	case st.Overdue && st.Last == nil:
		m.o.Log.WarnContext(ctx, "backup overdue: no backup recorded",
			slog.Bool("backup_overdue", true), slog.Duration("max_age", st.MaxAge))
	case st.Overdue:
		m.o.Log.WarnContext(ctx, "backup overdue",
			slog.Bool("backup_overdue", true), slog.Time("last_finished_at", st.Last.FinishedAt),
			slog.Duration("age", st.CheckedAt.Sub(st.Last.FinishedAt).Round(time.Minute)), slog.Duration("max_age", st.MaxAge))
	}
	if st.Last != nil && st.Last.MissingFiles > 0 {
		m.o.Log.WarnContext(ctx, "last backup misses stored files",
			slog.Bool("backup_incomplete", true), slog.Int("missing_files", st.Last.MissingFiles),
			slog.Time("last_finished_at", st.Last.FinishedAt))
	}
	return st, nil
}

// Run checks at start and then every interval until ctx ends.
func (m *Monitor) Run(ctx context.Context, interval time.Duration) {
	_, _ = m.Check(ctx)
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_, _ = m.Check(ctx)
		}
	}
}
