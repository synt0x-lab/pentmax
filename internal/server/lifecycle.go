package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/synt0x-lab/pentmax/internal/api/internalapi"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/lifecycle"
	"github.com/synt0x-lab/pentmax/internal/policy"
)

// LifecycleAdmin moves engagements through their lifecycle
// (lifecycle.Service). Every method takes the caller's query scope.
type LifecycleAdmin interface {
	Transition(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid id.ID, version uint32, in lifecycle.TransitionInput) error
	Timeline(ctx context.Context, sc policy.InternalScope, eid id.ID) ([]lifecycle.Event, error)
	Purge(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid id.ID, version uint32, confirmName string) error
	// Plan and Tombstones serve the admin-only retention status.
	Plan(ctx context.Context, days int) ([]lifecycle.Candidate, error)
	Tombstones(ctx context.Context) ([]lifecycle.TombstoneRecord, error)
}

// noLifecycle is used without a database (unit tests): no engagement exists.
type noLifecycle struct{}

func (noLifecycle) Transition(context.Context, policy.InternalScope, audit.Actor, id.ID, uint32, lifecycle.TransitionInput) error {
	return lifecycle.ErrNotFound
}

func (noLifecycle) Timeline(context.Context, policy.InternalScope, id.ID) ([]lifecycle.Event, error) {
	return nil, lifecycle.ErrNotFound
}

func (noLifecycle) Purge(context.Context, policy.InternalScope, audit.Actor, id.ID, uint32, string) error {
	return lifecycle.ErrNotFound
}

func (noLifecycle) Plan(context.Context, int) ([]lifecycle.Candidate, error) { return nil, nil }

func (noLifecycle) Tombstones(context.Context) ([]lifecycle.TombstoneRecord, error) { return nil, nil }

// lifecycleAPI implements transitions, the timeline and the purge. The
// answer of a change is the engagement as the engagements API shows it.
type lifecycleAPI struct {
	lifecycle   LifecycleAdmin
	engagements *engagementsAPI
	now         func() time.Time
	log         *slog.Logger
}

func (a *lifecycleAPI) transition(w http.ResponseWriter, r *http.Request, eid id.ID, ifMatch *string) {
	version, ok := requireVersion(w, r, ifMatch)
	if !ok {
		return
	}
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	var req internalapi.TransitionRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	in := lifecycle.TransitionInput{To: string(req.To), Reason: deref(req.Reason)}
	if req.Acknowledge != nil {
		in.Acknowledge = *req.Acknowledge
	}
	if err := a.lifecycle.Transition(r.Context(), sc, actorOf(r), eid, version, in); err != nil {
		a.writeError(w, r, err)
		return
	}
	a.engagements.get(w, r, eid)
}

func (a *lifecycleAPI) timeline(w http.ResponseWriter, r *http.Request, eid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	events, err := a.lifecycle.Timeline(r.Context(), sc, eid)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	out := internalapi.TimelineList{Items: make([]internalapi.TimelineEvent, 0, len(events))}
	for _, e := range events {
		warnings := e.Warnings
		if warnings == nil {
			warnings = []string{}
		}
		ev := internalapi.TimelineEvent{
			Id: e.ID, Kind: internalapi.TimelineEventKind(e.Kind),
			Warnings: warnings, Reason: e.Reason, At: e.At,
			Actor: internalapi.UserRef{Id: e.Actor.ID, DisplayName: e.Actor.Name},
		}
		if e.Kind == lifecycle.KindTransition {
			from, to := internalapi.EngagementState(e.From), internalapi.EngagementState(e.To)
			ev.From, ev.To = &from, &to
		}
		if e.Finding != nil {
			f := internalapi.TimelineFinding{}
			if !e.Finding.ID.IsZero() {
				fid, title := e.Finding.ID, e.Finding.Title
				f.Id, f.Title = &fid, &title
			}
			ev.Finding = &f
		}
		if e.Report != nil {
			ev.Report = &internalapi.TimelineReport{Id: e.Report.ID, Number: e.Report.Number}
		}
		if e.Retest != nil {
			ev.Retest = &internalapi.TimelineRetest{Id: e.Retest.ID, Number: e.Retest.Number}
		}
		out.Items = append(out.Items, ev)
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *lifecycleAPI) purge(w http.ResponseWriter, r *http.Request, eid id.ID, ifMatch *string) {
	version, ok := requireVersion(w, r, ifMatch)
	if !ok {
		return
	}
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	var req internalapi.PurgeRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	// The irreversible operation needs a fresh password confirmation, in
	// addition to the typed name.
	if !requireRecentAuth(w, r, a.now) {
		return
	}
	if err := a.lifecycle.Purge(r.Context(), sc, actorOf(r), eid, version, req.ConfirmName); err != nil {
		a.writeError(w, r, err)
		return
	}
	a.engagements.get(w, r, eid)
}

// writeError maps lifecycle errors to problem responses with fixed texts.
func (a *lifecycleAPI) writeError(w http.ResponseWriter, r *http.Request, err error) {
	var fe *lifecycle.FieldError
	var we *lifecycle.WarningsError
	switch {
	case errors.As(err, &we):
		writeProblemDetails(w, r, problem{
			Status: http.StatusConflict, Code: codePreconditionsUnmet, Warnings: we.Warnings,
			Detail: "The transition raises warnings. Acknowledge exactly these warnings and give a reason.",
		})
	case errors.As(err, &fe):
		writeProblemDetails(w, r, problem{
			Status: http.StatusBadRequest, Code: codeInvalidField, Field: fe.Field, Reason: fe.Reason,
			Detail: "A field of the request is not valid.",
		})
	case errors.Is(err, lifecycle.ErrNotFound):
		writeProblem(w, r, http.StatusNotFound, "")
	case errors.Is(err, lifecycle.ErrVersionMismatch):
		writeProblemCode(w, r, http.StatusPreconditionFailed, codeVersionMismatch,
			"The object was changed in the meantime. Reload it and apply your change again.")
	case errors.Is(err, lifecycle.ErrPurged):
		writeProblemCode(w, r, http.StatusConflict, codeEngagementPurged, "The engagement is purged and cannot change.")
	case errors.Is(err, lifecycle.ErrInvalidTransition):
		writeProblemCode(w, r, http.StatusConflict, codeInvalidTransition,
			"The engagement cannot move into this state from its current one.")
	case errors.Is(err, lifecycle.ErrNotPurgeable):
		writeProblemCode(w, r, http.StatusConflict, codeNotPurgeable, "Only closed or cancelled engagements can be purged.")
	case errors.Is(err, lifecycle.ErrRetestInProgress):
		writeProblemCode(w, r, http.StatusConflict, codeRetestInProgress,
			"A retest round is in progress. Complete or cancel it to leave retest.")
	default:
		a.log.ErrorContext(r.Context(), "engagement lifecycle failed", slog.String("error", err.Error()))
		writeProblem(w, r, http.StatusInternalServerError, "")
	}
}
