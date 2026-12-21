package server

import (
	"context"
	"log/slog"
	"math"
	"net/http"

	"github.com/synt0x-lab/pentmax/internal/api/internalapi"
	"github.com/synt0x-lab/pentmax/internal/diskmon"
)

// DiskMonitor reads the disk status (diskmon.Monitor).
type DiskMonitor interface {
	Status(ctx context.Context) (diskmon.Status, error)
}

// diskAPI implements GET /system/disk for admins. Nothing is stored or
// audited.
type diskAPI struct {
	monitor DiskMonitor
	log     *slog.Logger
}

func (a *diskAPI) status(w http.ResponseWriter, r *http.Request) {
	if a.monitor == nil {
		writeProblem(w, r, http.StatusNotFound, "")
		return
	}
	st, err := a.monitor.Status(r.Context())
	if err != nil {
		a.log.ErrorContext(r.Context(), "reading the disk status failed", slog.String("error", err.Error()))
		writeProblem(w, r, http.StatusInternalServerError, "")
		return
	}
	out := internalapi.DiskStatus{
		MinFreePercent: st.MinFreePercent,
		Filesystems:    make([]internalapi.DiskFilesystem, 0, len(st.Filesystems)),
		DatabaseBytes:  clampInt64(st.Database.Bytes),
		AuditBytes:     clampInt64(st.Database.AuditBytes),
		StoredFiles:    clampInt64(st.StoredFiles.Files),
		StoredBytes:    clampInt64(st.StoredFiles.Bytes),
		CheckedAt:      st.CheckedAt,
	}
	for _, f := range st.Filesystems {
		fs := internalapi.DiskFilesystem{
			Name: internalapi.DiskFilesystemName(f.Name), Path: f.Path,
			TotalBytes: clampInt64(f.Total), FreeBytes: clampInt64(f.Free), Low: f.Low,
		}
		if f.Err != "" {
			e := f.Err
			fs.Error = &e
		}
		out.Filesystems = append(out.Filesystems, fs)
	}
	writeJSON(w, http.StatusOK, out)
}

func clampInt64(n uint64) int64 {
	if n > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(n)
}
