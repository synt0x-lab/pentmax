package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/api/internalapi"
	"github.com/synt0x-lab/pentmax/internal/backup"
	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/id"
)

type fakeBackups struct {
	st  backup.Status
	err error
}

func (f fakeBackups) Status(context.Context) (backup.Status, error) { return f.st, f.err }

// TestBackupStatus: admins see the newest recorded backup and whether
// backups are overdue; without one the field is absent.
func TestBackupStatus(t *testing.T) {
	t.Parallel()
	const path = "/api/internal/system/backup"
	at := time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)
	runID, err := id.Parse("01a221e1-98b4-7a7b-acd6-9407e5256f05")
	if err != nil {
		t.Fatal(err)
	}
	sha := strings.Repeat("ab", 32)
	last := fakeBackups{st: backup.Status{
		MaxAge: 26 * time.Hour, Overdue: true, CheckedAt: at,
		Last: &backup.Run{
			ID: runID, SnapshotAt: at.Add(-30 * time.Hour), FinishedAt: at.Add(-29 * time.Hour), SchemaVersion: 13,
			ArchiveBytes: 1 << 20, ArchiveSHA256: sha, Tables: 48, Rows: 1234, Files: 7, FileBytes: 4096, MissingFiles: 1,
		},
	}}
	for name, tc := range map[string]struct {
		backups BackupMonitor
		status  int
		check   func(t *testing.T, got internalapi.BackupStatus)
	}{
		"last backup": {last, http.StatusOK, func(t *testing.T, got internalapi.BackupStatus) {
			if got.MaxAgeSeconds != 26*3600 || !got.Overdue || !got.CheckedAt.Equal(at) || got.Last == nil {
				t.Fatalf("got %+v", got)
			}
			if l := got.Last; l.Id != runID || l.ArchiveSha256 != sha || l.Rows != 1234 || l.Files != 7 || l.MissingFiles != 1 ||
				l.SchemaVersion != 13 || !l.SnapshotAt.Equal(at.Add(-30*time.Hour)) {
				t.Errorf("last = %+v", l)
			}
		}},
		"none yet": {fakeBackups{st: backup.Status{CheckedAt: at}}, http.StatusOK, func(t *testing.T, got internalapi.BackupStatus) {
			if got.Last != nil || got.Overdue || got.MaxAgeSeconds != 0 {
				t.Errorf("got %+v", got)
			}
		}},
		"failure": {fakeBackups{err: errors.New("db down")}, http.StatusInternalServerError, nil},
		"not set": {nil, http.StatusNotFound, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			auth := newFakeAuth()
			s := New(config.Default().Server, slog.New(slog.DiscardHandler), Options{
				Sessions: auth, Auth: auth, SPA: testSPA(), Backup: tc.backups,
			})
			e := &authEnv{h: s.Handler(), fake: auth, srv: s}
			rec := e.do(t, http.MethodGet, path, "", withCookie(tokenAdmin))
			if rec.Code != tc.status {
				t.Fatalf("status %d %s", rec.Code, rec.Body)
			}
			if tc.check == nil {
				return
			}
			var got internalapi.BackupStatus
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if name == "none yet" && strings.Contains(rec.Body.String(), `"last"`) {
				t.Errorf("body names a last backup: %s", rec.Body)
			}
			tc.check(t, got)
		})
	}
}
