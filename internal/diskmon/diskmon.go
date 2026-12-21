// Package diskmon watches the space pentmax writes to:
// the file systems of its local directories, the size of its database
// schema and the bytes of its stored files. It logs a warning while a file
// system is low and serves an admin status. It never refuses writes.
package diskmon

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"time"

	"github.com/synt0x-lab/pentmax/internal/db"
	"github.com/synt0x-lab/pentmax/internal/db/store"
)

// CheckInterval is how often the server checks the file systems.
const CheckInterval = time.Hour

// Space is the size of a file system and the space available to pentmax.
type Space struct {
	Total, Free uint64
}

// Location names (the API's enum).
const (
	LocationFiles           = "files"
	LocationReportTemplates = "report_templates"
)

// Location is a local directory pentmax writes to.
type Location struct {
	// Name says what is stored there, e.g. "files".
	Name string
	Path string
}

// Filesystem is the space of one location.
type Filesystem struct {
	Location
	Space
	// Low is true when Free is below the configured share of Total.
	Low bool
	// Err is why the space could not be read ("" when it was).
	Err string
}

// FreePercent is Free as a share of Total, 0 for an unreadable location.
func (f Filesystem) FreePercent() float64 {
	if f.Total == 0 {
		return 0
	}
	return float64(f.Free) * 100 / float64(f.Total)
}

// StoredFiles are the totals of the attachments table, on any backend.
type StoredFiles struct {
	Files, Bytes uint64
}

// Status is what the admin page shows.
type Status struct {
	MinFreePercent int
	Filesystems    []Filesystem
	Database       db.SchemaSize
	StoredFiles    StoredFiles
	CheckedAt      time.Time
}

// Options are the dependencies of a Monitor.
type Options struct {
	// Locations are the directories to watch; duplicates are dropped.
	Locations []Location
	// DB is the application pool.
	DB *sql.DB
	// MinFreePercent is the warning threshold; 0 turns the warning off.
	MinFreePercent int
	Log            *slog.Logger
	// Space defaults to the operating system's file system statistics.
	Space func(path string) (Space, error)
	// Now defaults to time.Now.
	Now func() time.Time
}

// Monitor checks disk space.
type Monitor struct {
	o Options
}

// New returns a Monitor.
func New(o Options) *Monitor {
	if o.Space == nil {
		o.Space = space
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	seen := map[string]bool{}
	locs := make([]Location, 0, len(o.Locations))
	for _, l := range o.Locations {
		if l.Path == "" || seen[l.Path] {
			continue
		}
		seen[l.Path] = true
		locs = append(locs, l)
	}
	o.Locations = locs
	return &Monitor{o: o}
}

// Filesystems reads the space of every location. An unreadable location is
// reported in its entry, not as an error.
func (m *Monitor) Filesystems() []Filesystem {
	out := make([]Filesystem, 0, len(m.o.Locations))
	for _, l := range m.o.Locations {
		f := Filesystem{Location: l}
		s, err := m.o.Space(l.Path)
		if err != nil {
			f.Err = err.Error()
		} else {
			f.Space = s
			f.Low = m.o.MinFreePercent > 0 && s.Free*100 < s.Total*uint64(m.o.MinFreePercent)
		}
		out = append(out, f)
	}
	return out
}

// Status reads everything the admin page shows.
func (m *Monitor) Status(ctx context.Context) (Status, error) {
	st := Status{MinFreePercent: m.o.MinFreePercent, Filesystems: m.Filesystems(), CheckedAt: m.o.Now().UTC()}
	size, err := db.GetSchemaSize(ctx, m.o.DB)
	if err != nil {
		return Status{}, err
	}
	st.Database = size
	files, err := store.New(m.o.DB).SumStoredFiles(ctx)
	if err != nil {
		return Status{}, fmt.Errorf("summing stored files: %w", err)
	}
	st.StoredFiles = StoredFiles{Files: uint64(files.Files), Bytes: uint64(files.Bytes)} //nolint:gosec // G115: a count and a sum of sizes are never negative.
	return st, nil
}

// Check logs a warning for every low location and an error for every
// unreadable one; it returns the locations it read.
func (m *Monitor) Check(ctx context.Context) []Filesystem {
	fs := m.Filesystems()
	for _, f := range fs {
		switch {
		case f.Err != "":
			m.o.Log.ErrorContext(ctx, "disk space could not be read",
				slog.String("location", f.Name), slog.String("path", f.Path), slog.String("error", f.Err))
		case f.Low:
			m.o.Log.WarnContext(ctx, "disk space low",
				slog.Bool("disk_low", true),
				slog.String("location", f.Name), slog.String("path", f.Path),
				slog.Uint64("free_bytes", f.Free), slog.Uint64("total_bytes", f.Total),
				slog.Float64("free_percent", f.FreePercent()), slog.Int("min_free_percent", m.o.MinFreePercent))
		}
	}
	return fs
}

// Run checks at start and then every interval until ctx ends.
func (m *Monitor) Run(ctx context.Context, interval time.Duration) {
	m.Check(ctx)
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.Check(ctx)
		}
	}
}
