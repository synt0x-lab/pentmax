package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/synt0x-lab/pentmax/internal/api/internalapi"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/settings"
)

// SettingsAdmin reads and changes the organization settings
// (settings.Service).
type SettingsAdmin interface {
	Get(ctx context.Context) (settings.Settings, error)
	Update(ctx context.Context, a audit.Actor, version uint32, in settings.Input) (settings.Settings, error)
}

// noSettings is used without a database (unit tests): the defaults, which
// cannot be changed.
type noSettings struct{}

func (noSettings) Get(context.Context) (settings.Settings, error) {
	return settings.Settings{Version: 1}, nil
}

func (noSettings) Update(context.Context, audit.Actor, uint32, settings.Input) (settings.Settings, error) {
	return settings.Settings{}, settings.ErrVersionMismatch
}

// settingsAPI implements the settings routes: every internal user reads
// them, admins change them after a recent re-authentication.
type settingsAPI struct {
	settings SettingsAdmin
	now      func() time.Time
	log      *slog.Logger
}

func (a *settingsAPI) get(w http.ResponseWriter, r *http.Request) {
	s, err := a.settings.Get(r.Context())
	a.respond(w, r, s, err)
}

func (a *settingsAPI) update(w http.ResponseWriter, r *http.Request, ifMatch *string) {
	version, ok := requireVersion(w, r, ifMatch)
	if !ok {
		return
	}
	var req internalapi.SettingsInput
	if !decodeJSON(w, r, &req) {
		return
	}
	// Turning review off weakens a control: like other security-relevant
	// admin changes it needs a fresh password confirmation.
	if !requireRecentAuth(w, r, a.now) {
		return
	}
	s, err := a.settings.Update(r.Context(), actorOf(r), version, settings.Input{ReviewRequired: req.ReviewRequired})
	a.respond(w, r, s, err)
}

func (a *settingsAPI) respond(w http.ResponseWriter, r *http.Request, s settings.Settings, err error) {
	switch {
	case errors.Is(err, settings.ErrVersionMismatch):
		writeProblemCode(w, r, http.StatusPreconditionFailed, codeVersionMismatch,
			"The settings were changed in the meantime. Reload them and apply your change again.")
		return
	case err != nil:
		a.log.ErrorContext(r.Context(), "settings operation failed", slog.String("error", err.Error()))
		writeProblem(w, r, http.StatusInternalServerError, "")
		return
	}
	out := internalapi.Settings{ReviewRequired: s.ReviewRequired, Version: int(s.Version), UpdatedAt: s.UpdatedAt}
	if s.UpdatedBy != nil {
		out.UpdatedBy = &internalapi.UserRef{Id: s.UpdatedBy.ID, DisplayName: s.UpdatedBy.Name}
	}
	setETag(w, s.Version)
	writeJSON(w, http.StatusOK, out)
}
