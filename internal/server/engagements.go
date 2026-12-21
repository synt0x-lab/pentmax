package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/synt0x-lab/pentmax/internal/api/internalapi"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/engagements"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/policy"
)

// EngagementAdmin manages engagements and their teams (engagements.Service).
// Every method takes the caller's query scope.
type EngagementAdmin interface {
	List(ctx context.Context, sc policy.InternalScope) ([]engagements.Summary, error)
	Get(ctx context.Context, sc policy.InternalScope, eid id.ID) (engagements.Engagement, error)
	Create(ctx context.Context, sc policy.InternalScope, a audit.Actor, in engagements.NewEngagement) (engagements.Engagement, error)
	Update(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid id.ID, version uint32, in engagements.Update) (engagements.Engagement, error)
	Delete(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid id.ID, version uint32) error
	Assign(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, uid id.ID) error
	Unassign(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, uid id.ID) error
}

// noEngagements is used without a database (unit tests): none exist.
type noEngagements struct{}

func (noEngagements) List(context.Context, policy.InternalScope) ([]engagements.Summary, error) {
	return nil, nil
}

func (noEngagements) Get(context.Context, policy.InternalScope, id.ID) (engagements.Engagement, error) {
	return engagements.Engagement{}, engagements.ErrNotFound
}

func (noEngagements) Create(context.Context, policy.InternalScope, audit.Actor, engagements.NewEngagement) (engagements.Engagement, error) {
	return engagements.Engagement{}, errors.New("engagement administration not configured")
}

func (noEngagements) Update(context.Context, policy.InternalScope, audit.Actor, id.ID, uint32, engagements.Update) (engagements.Engagement, error) {
	return engagements.Engagement{}, engagements.ErrNotFound
}

func (noEngagements) Delete(context.Context, policy.InternalScope, audit.Actor, id.ID, uint32) error {
	return engagements.ErrNotFound
}

func (noEngagements) Assign(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID) error {
	return engagements.ErrNotFound
}

func (noEngagements) Unassign(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID) error {
	return engagements.ErrNotFound
}

// engagementsAPI implements the /engagements endpoints. Reads are open to
// internal users and scoped; changes are behind policy.Admin.
type engagementsAPI struct {
	engagements EngagementAdmin
	log         *slog.Logger
}

func (a *engagementsAPI) list(w http.ResponseWriter, r *http.Request) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	list, err := a.engagements.List(r.Context(), sc)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	out := internalapi.EngagementList{Engagements: make([]internalapi.EngagementSummary, 0, len(list))}
	for _, e := range list {
		s := apiEngagementSummary(e)
		c := e.OpenFindings
		s.OpenFindings = &internalapi.SeverityCounts{Critical: c.Critical, High: c.High, Medium: c.Medium, Low: c.Low, Info: c.Info}
		out.Engagements = append(out.Engagements, s)
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *engagementsAPI) get(w http.ResponseWriter, r *http.Request, eid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	e, err := a.engagements.Get(r.Context(), sc, eid)
	a.respond(w, r, http.StatusOK, e, err)
}

func (a *engagementsAPI) create(w http.ResponseWriter, r *http.Request) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	var req internalapi.EngagementInput
	if !decodeJSON(w, r, &req) {
		return
	}
	e, err := a.engagements.Create(r.Context(), sc, actorOf(r), engagements.NewEngagement{
		ClientID: req.ClientId, Name: req.Name, Description: deref(req.Description),
		ReportLocale: deref(req.ReportLocale), OwnerID: req.OwnerId,
	})
	a.respond(w, r, http.StatusCreated, e, err)
}

func (a *engagementsAPI) update(w http.ResponseWriter, r *http.Request, eid id.ID, ifMatch *string) {
	version, ok := requireVersion(w, r, ifMatch)
	if !ok {
		return
	}
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	var req internalapi.EngagementUpdate
	if !decodeJSON(w, r, &req) {
		return
	}
	e, err := a.engagements.Update(r.Context(), sc, actorOf(r), eid, version, engagements.Update{
		Name: req.Name, Description: deref(req.Description), ReportLocale: deref(req.ReportLocale), OwnerID: req.OwnerId,
	})
	a.respond(w, r, http.StatusOK, e, err)
}

func (a *engagementsAPI) delete(w http.ResponseWriter, r *http.Request, eid id.ID, ifMatch *string) {
	version, ok := requireVersion(w, r, ifMatch)
	if !ok {
		return
	}
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	if err := a.engagements.Delete(r.Context(), sc, actorOf(r), eid, version); err != nil {
		a.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *engagementsAPI) assign(w http.ResponseWriter, r *http.Request, eid, uid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	if err := a.engagements.Assign(r.Context(), sc, actorOf(r), eid, uid); err != nil {
		a.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *engagementsAPI) unassign(w http.ResponseWriter, r *http.Request, eid, uid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	if err := a.engagements.Unassign(r.Context(), sc, actorOf(r), eid, uid); err != nil {
		a.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *engagementsAPI) respond(w http.ResponseWriter, r *http.Request, status int, e engagements.Engagement, err error) {
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	s := apiEngagementSummary(e.Summary)
	out := internalapi.Engagement{
		Id: s.Id, Name: s.Name, Description: e.Description, Client: s.Client, Owner: s.Owner,
		ReportLocale: s.ReportLocale, Version: s.Version, CreatedAt: s.CreatedAt, UpdatedAt: s.UpdatedAt,
		State: s.State, StateChangedAt: s.StateChangedAt,
		Transitions: make([]internalapi.EngagementState, 0, len(e.Transitions)),
		Team:        make([]internalapi.Assignment, 0, len(e.Team)),
	}
	for _, t := range e.Transitions {
		out.Transitions = append(out.Transitions, internalapi.EngagementState(t))
	}
	if e.Purged != nil {
		out.Purged = &internalapi.Tombstone{
			At: e.Purged.At, Mode: internalapi.PurgeMode(e.Purged.Report.Mode), Report: apiPurgeReport(e.Purged.Report),
		}
		if !e.Purged.By.ID.IsZero() {
			out.Purged.By = &internalapi.UserRef{Id: e.Purged.By.ID, DisplayName: e.Purged.By.Name}
		}
	}
	for _, m := range e.Team {
		out.Team = append(out.Team, internalapi.Assignment{
			UserId: m.UserID, DisplayName: m.DisplayName, Email: m.Email,
			Role: internalapi.AssignmentRole(m.Role), Active: m.Active, AssignedAt: m.AssignedAt,
		})
	}
	setETag(w, e.Version)
	writeJSON(w, status, out)
}

// writeError maps engagement errors to problem responses with fixed texts.
func (a *engagementsAPI) writeError(w http.ResponseWriter, r *http.Request, err error) {
	if writeFrozen(w, r, err) {
		return
	}
	var fe *engagements.FieldError
	switch {
	case errors.As(err, &fe):
		writeProblemDetails(w, r, problem{
			Status: http.StatusBadRequest, Code: codeInvalidField, Field: fe.Field,
			Detail: "A field of the request is not valid.",
		})
	case errors.Is(err, engagements.ErrNotFound):
		writeProblem(w, r, http.StatusNotFound, "")
	case errors.Is(err, engagements.ErrVersionMismatch):
		writeProblemCode(w, r, http.StatusPreconditionFailed, codeVersionMismatch,
			"The object was changed in the meantime. Reload it and apply your change again.")
	case errors.Is(err, engagements.ErrNotAssignable):
		writeProblemCode(w, r, http.StatusConflict, codeNotAssignable,
			"Only active admins and pentesters can be assigned.")
	case errors.Is(err, engagements.ErrOwnerAssignment):
		writeProblemCode(w, r, http.StatusConflict, codeOwnerAssignment,
			"The owner stays assigned; choose another owner first.")
	case errors.Is(err, engagements.ErrPurged):
		writeProblemCode(w, r, http.StatusConflict, codeEngagementPurged, "The engagement is purged and cannot change.")
	case errors.Is(err, engagements.ErrLocaleLocked):
		writeProblemCode(w, r, http.StatusConflict, codeReportLocaleLocked,
			"The engagement has report versions, so its report locale cannot change.")
	case errors.Is(err, engagements.ErrNotDraft):
		writeProblemCode(w, r, http.StatusConflict, codeEngagementNotDraft,
			"Only draft engagements can be deleted. Cancel or close the engagement and purge it instead.")
	default:
		a.log.ErrorContext(r.Context(), "engagement administration failed", slog.String("error", err.Error()))
		writeProblem(w, r, http.StatusInternalServerError, "")
	}
}

func apiEngagementSummary(e engagements.Summary) internalapi.EngagementSummary {
	s := internalapi.EngagementSummary{
		Id: e.ID, Name: e.Name, ReportLocale: e.ReportLocale, Version: int(e.Version),
		Client: internalapi.ClientRef{Name: e.Client.Name},
		Owner:  internalapi.UserRef{Id: e.Owner.ID, DisplayName: e.Owner.Name},
		State:  internalapi.EngagementState(e.State), StateChangedAt: e.StateChangedAt,
		CreatedAt: e.CreatedAt, UpdatedAt: e.UpdatedAt,
	}
	if !e.Client.ID.IsZero() { // a tombstone's client may be deleted
		s.Client.Id = &e.Client.ID
	}
	return s
}
