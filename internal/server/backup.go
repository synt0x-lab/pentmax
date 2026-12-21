package server

import (
	"context"
	"log/slog"
	"net/http"

	"github.com/synt0x-lab/pentmax/internal/api/internalapi"
	"github.com/synt0x-lab/pentmax/internal/backup"
)

// BackupMonitor reads the backup status (backup.Monitor).
type BackupMonitor interface {
	Status(ctx context.Context) (backup.Status, error)
}

// backupAPI implements GET /system/backup for admins. Nothing is stored or
// audited.
type backupAPI struct {
	monitor BackupMonitor
	log     *slog.Logger
}

func (a *backupAPI) status(w http.ResponseWriter, r *http.Request) {
	if a.monitor == nil {
		writeProblem(w, r, http.StatusNotFound, "")
		return
	}
	st, err := a.monitor.Status(r.Context())
	if err != nil {
		a.log.ErrorContext(r.Context(), "reading the backup status failed", slog.String("error", err.Error()))
		writeProblem(w, r, http.StatusInternalServerError, "")
		return
	}
	out := internalapi.BackupStatus{
		MaxAgeSeconds: int64(st.MaxAge.Seconds()),
		Overdue:       st.Overdue,
		CheckedAt:     st.CheckedAt,
	}
	if l := st.Last; l != nil {
		out.Last = &internalapi.BackupRun{
			Id: l.ID, SnapshotAt: l.SnapshotAt, FinishedAt: l.FinishedAt, SchemaVersion: l.SchemaVersion,
			ArchiveBytes: l.ArchiveBytes, ArchiveSha256: l.ArchiveSHA256, Tables: l.Tables, Rows: l.Rows,
			Files: l.Files, FileBytes: l.FileBytes, MissingFiles: l.MissingFiles,
		}
	}
	writeJSON(w, http.StatusOK, out)
}
