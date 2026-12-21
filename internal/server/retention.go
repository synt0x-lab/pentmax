package server

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/synt0x-lab/pentmax/internal/api/internalapi"
	"github.com/synt0x-lab/pentmax/internal/lifecycle"
)

// RetentionConfig is the retention setting the status shows.
type RetentionConfig struct {
	EvidenceDays int
	DryRun       bool
}

// retentionAPI implements GET /system/retention for admins: the setting,
// the engagements due for purge and the recent purges. Nothing is stored
// or audited.
type retentionAPI struct {
	lifecycle LifecycleAdmin
	config    RetentionConfig
	now       func() time.Time
	log       *slog.Logger
}

func (a *retentionAPI) status(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	plan, err := a.lifecycle.Plan(ctx, a.config.EvidenceDays)
	if err != nil {
		a.log.ErrorContext(ctx, "listing purge candidates failed", slog.String("error", err.Error()))
		writeProblem(w, r, http.StatusInternalServerError, "")
		return
	}
	tombstones, err := a.lifecycle.Tombstones(ctx)
	if err != nil {
		a.log.ErrorContext(ctx, "listing tombstones failed", slog.String("error", err.Error()))
		writeProblem(w, r, http.StatusInternalServerError, "")
		return
	}
	now := a.now()
	out := internalapi.RetentionStatus{
		EvidenceDays: a.config.EvidenceDays, DryRun: a.config.DryRun,
		Candidates: make([]internalapi.RetentionCandidate, 0, len(plan)),
		Purged:     make([]internalapi.PurgedEngagement, 0, len(tombstones)),
	}
	for _, c := range plan {
		out.Candidates = append(out.Candidates, internalapi.RetentionCandidate{
			Id: c.ID, Name: c.Name, ClientName: c.Client, OwnerName: c.Owner, State: internalapi.EngagementState(c.State),
			ChangedAt: c.ChangedAt, DueAt: c.DueAt, Due: c.Due(now),
		})
	}
	for _, t := range tombstones {
		p := internalapi.PurgedEngagement{
			Id: t.ID, Name: t.Name, ClientName: t.Client, PurgedAt: t.At,
			Mode: internalapi.PurgeMode(t.Report.Mode), Report: apiPurgeReport(t.Report),
		}
		if !t.By.ID.IsZero() {
			p.By = &internalapi.UserRef{Id: t.By.ID, DisplayName: t.By.Name}
		}
		out.Purged = append(out.Purged, p)
	}
	writeJSON(w, http.StatusOK, out)
}

// apiPurgeReport converts a purge report.
func apiPurgeReport(r lifecycle.PurgeReport) internalapi.PurgeReport {
	out := internalapi.PurgeReport{Deleted: make(map[string]int, len(r.Deleted)), Files: r.Files}
	for k, n := range r.Deleted {
		out.Deleted[k] = int(n)
	}
	if r.RetentionDays > 0 {
		d := r.RetentionDays
		out.RetentionDays = &d
	}
	if r.Blobs != nil {
		out.Blobs = &internalapi.PurgeBlobs{Removed: r.Blobs.Removed, Failed: r.Blobs.Failed}
	}
	return out
}
