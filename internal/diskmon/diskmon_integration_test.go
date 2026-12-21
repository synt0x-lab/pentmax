//go:build integration

package diskmon_test

import (
	"log/slog"
	"os"
	"testing"

	"github.com/synt0x-lab/pentmax/internal/db"
	"github.com/synt0x-lab/pentmax/internal/db/dbtest"
	"github.com/synt0x-lab/pentmax/internal/diskmon"
)

var mysqlServer *dbtest.Server

func TestMain(m *testing.M) { os.Exit(dbtest.Main(m, &mysqlServer)) }

// TestStatus: the application account reads the schema size, the audit
// table's share and the stored-file totals.
func TestStatus(t *testing.T) {
	t.Parallel()
	cfg := mysqlServer.Database(t)
	mig, err := db.Open(t.Context(), cfg, db.RoleMigrate, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mig.Close() })
	m, err := db.NewMigrator(mig, cfg.Name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Up(t.Context()); err != nil {
		t.Fatal(err)
	}
	app, err := db.Open(t.Context(), cfg, db.RoleApp, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.Close() })

	dir := t.TempDir()
	mon := diskmon.New(diskmon.Options{
		Locations: []diskmon.Location{{Name: diskmon.LocationFiles, Path: dir}},
		DB:        app, MinFreePercent: 10, Log: slog.New(slog.DiscardHandler),
	})
	st, err := mon.Status(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	// Every table has at least one page of data or index.
	if st.Database.Bytes == 0 || st.Database.AuditBytes == 0 || st.Database.AuditBytes >= st.Database.Bytes {
		t.Errorf("schema size = %+v", st.Database)
	}
	if st.StoredFiles != (diskmon.StoredFiles{}) {
		t.Errorf("stored files of an empty schema = %+v", st.StoredFiles)
	}
	if len(st.Filesystems) != 1 || st.Filesystems[0].Total == 0 || st.Filesystems[0].Err != "" || st.MinFreePercent != 10 {
		t.Errorf("filesystems = %+v", st.Filesystems)
	}
}
