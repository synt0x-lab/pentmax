package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/api/internalapi"
	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/db"
	"github.com/synt0x-lab/pentmax/internal/diskmon"
)

type fakeDisk struct {
	st  diskmon.Status
	err error
}

func (f fakeDisk) Status(context.Context) (diskmon.Status, error) { return f.st, f.err }

// TestDiskStatus: admins see each location with its space or its error,
// the database and audit sizes and the stored-file totals.
func TestDiskStatus(t *testing.T) {
	t.Parallel()
	const path = "/api/internal/system/disk"
	at := time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)
	ok := fakeDisk{st: diskmon.Status{
		MinFreePercent: 10,
		Filesystems: []diskmon.Filesystem{
			{Location: diskmon.Location{Name: diskmon.LocationFiles, Path: "/data/files"}, Space: diskmon.Space{Total: 1000, Free: 50}, Low: true},
			{Location: diskmon.Location{Name: diskmon.LocationReportTemplates, Path: "/data/templates"}, Err: "permission denied"},
		},
		Database:    db.SchemaSize{Bytes: 5 << 20, AuditBytes: 1 << 20},
		StoredFiles: diskmon.StoredFiles{Files: 3, Bytes: 4096},
		CheckedAt:   at,
	}}
	for name, tc := range map[string]struct {
		disk   DiskMonitor
		status int
	}{
		"status":  {ok, http.StatusOK},
		"failure": {fakeDisk{err: errors.New("db down")}, http.StatusInternalServerError},
		"not set": {nil, http.StatusNotFound},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			auth := newFakeAuth()
			s := New(config.Default().Server, slog.New(slog.DiscardHandler), Options{
				Sessions: auth, Auth: auth, SPA: testSPA(), Disk: tc.disk,
			})
			e := &authEnv{h: s.Handler(), fake: auth, srv: s}
			rec := e.do(t, http.MethodGet, path, "", withCookie(tokenAdmin))
			if rec.Code != tc.status {
				t.Fatalf("status %d %s", rec.Code, rec.Body)
			}
			if tc.status != http.StatusOK {
				return
			}
			var got internalapi.DiskStatus
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if got.MinFreePercent != 10 || got.DatabaseBytes != 5<<20 || got.AuditBytes != 1<<20 || got.StoredFiles != 3 ||
				got.StoredBytes != 4096 || !got.CheckedAt.Equal(at) || len(got.Filesystems) != 2 {
				t.Fatalf("got %s", rec.Body)
			}
			if f := got.Filesystems[0]; f.Name != internalapi.Files || !f.Low || f.FreeBytes != 50 || f.TotalBytes != 1000 || f.Error != nil {
				t.Errorf("files = %+v", f)
			}
			if f := got.Filesystems[1]; f.Error == nil || *f.Error != "permission denied" || f.Low {
				t.Errorf("templates = %+v", f)
			}
		})
	}
}
