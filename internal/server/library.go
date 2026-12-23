package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/synt0x-lab/pentmax/internal/api/internalapi"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/findings"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/library"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/vulnatrix"
)

// Problem codes of the finding library.
const (
	codeSourceTranslation = "source_translation"
	codeLocaleNotEnabled  = "locale_not_enabled"
)

// LibraryAdmin manages the finding library (library.Service).
// The library is organization-wide; only saving a finding as a template
// reads engagement data, through the caller's query scope.
type LibraryAdmin interface {
	Locales() []string
	List(ctx context.Context) ([]library.Summary, error)
	Get(ctx context.Context, viewer, tid id.ID) (library.Template, error)
	Create(ctx context.Context, a audit.Actor, in library.NewTemplate) (library.Template, error)
	CreateFromFinding(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, fid id.ID) (library.Template, error)
	Update(ctx context.Context, a audit.Actor, tid id.ID, version uint32, in library.Classification) (library.Template, error)
	PutTranslation(ctx context.Context, a audit.Actor, tid id.ID, version uint32, locale string, in findings.TextInput) (library.Template, error)
	DeleteTranslation(ctx context.Context, a audit.Actor, tid id.ID, version uint32, locale string) (library.Template, error)
	ClearSourceChanged(ctx context.Context, a audit.Actor, tid id.ID, version uint32, locale string) (library.Template, error)
	Delete(ctx context.Context, a audit.Actor, tid id.ID, version uint32) error
	PreviewVulnatrix(ctx context.Context, a audit.Actor, f vulnatrix.Files) (library.VulnatrixPreview, error)
	ImportVulnatrix(ctx context.Context, a audit.Actor, in library.VulnatrixImport) (library.VulnatrixResult, error)
}

// noLibrary is used without a database (unit tests): the library is empty
// and only en is configured.
type noLibrary struct{}

func (noLibrary) Locales() []string { return []string{config.FallbackLocale} }

func (noLibrary) List(context.Context) ([]library.Summary, error) { return nil, nil }

func (noLibrary) Get(context.Context, id.ID, id.ID) (library.Template, error) {
	return library.Template{}, library.ErrNotFound
}

func (noLibrary) Create(context.Context, audit.Actor, library.NewTemplate) (library.Template, error) {
	return library.Template{}, library.ErrTooMany
}

func (noLibrary) CreateFromFinding(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID) (library.Template, error) {
	return library.Template{}, findings.ErrNotFound
}

func (noLibrary) Update(context.Context, audit.Actor, id.ID, uint32, library.Classification) (library.Template, error) {
	return library.Template{}, library.ErrNotFound
}

func (noLibrary) PutTranslation(context.Context, audit.Actor, id.ID, uint32, string, findings.TextInput) (library.Template, error) {
	return library.Template{}, library.ErrNotFound
}

func (noLibrary) DeleteTranslation(context.Context, audit.Actor, id.ID, uint32, string) (library.Template, error) {
	return library.Template{}, library.ErrNotFound
}

func (noLibrary) Delete(context.Context, audit.Actor, id.ID, uint32) error {
	return library.ErrNotFound
}

func (noLibrary) ClearSourceChanged(context.Context, audit.Actor, id.ID, uint32, string) (library.Template, error) {
	return library.Template{}, library.ErrNotFound
}

func (noLibrary) PreviewVulnatrix(context.Context, audit.Actor, vulnatrix.Files) (library.VulnatrixPreview, error) {
	return library.VulnatrixPreview{}, &vulnatrix.FileError{File: vulnatrix.ChecksumsFile, Reason: vulnatrix.ReasonEmpty}
}

func (noLibrary) ImportVulnatrix(context.Context, audit.Actor, library.VulnatrixImport) (library.VulnatrixResult, error) {
	return library.VulnatrixResult{}, &vulnatrix.FileError{File: vulnatrix.ChecksumsFile, Reason: vulnatrix.ReasonEmpty}
}

// libraryAPI implements the library routes. They are open to internal
// users, except the deletion of a template and the import from Vulnatrix
// (admins, by route policy).
type libraryAPI struct {
	library LibraryAdmin
	log     *slog.Logger
}

func (a *libraryAPI) locales(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, internalapi.ReportLocaleList{Locales: a.library.Locales(), Fallback: config.FallbackLocale})
}

func (a *libraryAPI) list(w http.ResponseWriter, r *http.Request) {
	items, err := a.library.List(r.Context())
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	out := internalapi.TemplateList{Items: make([]internalapi.TemplateSummary, 0, len(items))}
	for _, it := range items {
		out.Items = append(out.Items, apiTemplateSummary(it))
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *libraryAPI) get(w http.ResponseWriter, r *http.Request, tid id.ID) {
	p, ok := current(r)
	if !ok {
		writeProblem(w, r, http.StatusUnauthorized, "Authentication required.")
		return
	}
	t, err := a.library.Get(r.Context(), p.UserID, tid)
	a.respond(w, r, http.StatusOK, t, err)
}

func (a *libraryAPI) create(w http.ResponseWriter, r *http.Request) {
	var req internalapi.TemplateInput
	if !decodeJSON(w, r, &req) {
		return
	}
	in := library.NewTemplate{
		Classification: library.Classification{
			Severity: findings.SeverityInput{CVSS: deref(req.Cvss), Reason: deref(req.SeverityReason)}, CWE: req.Cwe,
		},
		Locale: deref(req.Locale),
		Text: findings.TextInput{
			Title: req.Title, Description: deref(req.Description), Impact: deref(req.Impact),
			Recommendation: deref(req.Recommendation), References: deref(req.References),
		},
	}
	if req.Severity != nil {
		in.Severity.Severity = string(*req.Severity)
	}
	t, err := a.library.Create(r.Context(), actorOf(r), in)
	a.respond(w, r, http.StatusCreated, t, err)
}

func (a *libraryAPI) update(w http.ResponseWriter, r *http.Request, tid id.ID, ifMatch *string) {
	version, ok := requireVersion(w, r, ifMatch)
	if !ok {
		return
	}
	var req internalapi.TemplateSeverityInput
	if !decodeJSON(w, r, &req) {
		return
	}
	in := library.Classification{
		Severity: findings.SeverityInput{CVSS: deref(req.Cvss), Reason: deref(req.SeverityReason)}, CWE: req.Cwe,
	}
	if req.Severity != nil {
		in.Severity.Severity = string(*req.Severity)
	}
	t, err := a.library.Update(r.Context(), actorOf(r), tid, version, in)
	a.respond(w, r, http.StatusOK, t, err)
}

func (a *libraryAPI) delete(w http.ResponseWriter, r *http.Request, tid id.ID, ifMatch *string) {
	version, ok := requireVersion(w, r, ifMatch)
	if !ok {
		return
	}
	if err := a.library.Delete(r.Context(), actorOf(r), tid, version); err != nil {
		a.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *libraryAPI) putTranslation(w http.ResponseWriter, r *http.Request, tid id.ID, locale string, ifMatch *string) {
	if !validLocaleParam(w, r, locale) {
		return
	}
	version, ok := requireVersion(w, r, ifMatch)
	if !ok {
		return
	}
	var req internalapi.TranslationInput
	if !decodeJSON(w, r, &req) {
		return
	}
	t, err := a.library.PutTranslation(r.Context(), actorOf(r), tid, version, locale, findings.TextInput{
		Title: req.Title, Description: deref(req.Description), Impact: deref(req.Impact),
		Recommendation: deref(req.Recommendation), References: deref(req.References),
	})
	a.respond(w, r, http.StatusOK, t, err)
}

func (a *libraryAPI) deleteTranslation(w http.ResponseWriter, r *http.Request, tid id.ID, locale string, ifMatch *string) {
	if !validLocaleParam(w, r, locale) {
		return
	}
	version, ok := requireVersion(w, r, ifMatch)
	if !ok {
		return
	}
	t, err := a.library.DeleteTranslation(r.Context(), actorOf(r), tid, version, locale)
	a.respond(w, r, http.StatusOK, t, err)
}

func (a *libraryAPI) clearSourceChanged(w http.ResponseWriter, r *http.Request, tid id.ID, locale string, ifMatch *string) {
	if !validLocaleParam(w, r, locale) {
		return
	}
	version, ok := requireVersion(w, r, ifMatch)
	if !ok {
		return
	}
	t, err := a.library.ClearSourceChanged(r.Context(), actorOf(r), tid, version, locale)
	a.respond(w, r, http.StatusOK, t, err)
}

// saveFinding saves a finding as a template, through the caller's scope.
func (a *libraryAPI) saveFinding(w http.ResponseWriter, r *http.Request, eid, fid id.ID) {
	sc, ok := scopeOf(w, r)
	if !ok {
		return
	}
	t, err := a.library.CreateFromFinding(r.Context(), sc, actorOf(r), eid, fid)
	a.respond(w, r, http.StatusCreated, t, err)
}

// validLocaleParam answers 400 for a locale path parameter that is not a
// canonical tag; the spec's pattern is not enforced by the generated code.
func validLocaleParam(w http.ResponseWriter, r *http.Request, locale string) bool {
	if !config.ValidLocale(locale) {
		writeProblem(w, r, http.StatusBadRequest, "Invalid request parameter.")
		return false
	}
	return true
}

func (a *libraryAPI) respond(w http.ResponseWriter, r *http.Request, status int, t library.Template, err error) {
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	setETag(w, t.Version)
	writeJSON(w, status, apiTemplate(t))
}

// writeError maps library errors to problem responses with fixed texts.
func (a *libraryAPI) writeError(w http.ResponseWriter, r *http.Request, err error) {
	var fe *library.FieldError
	switch {
	case writeVulnatrixError(w, r, err):
	case errors.As(err, &fe):
		writeProblemDetails(w, r, problem{
			Status: http.StatusBadRequest, Code: codeInvalidField, Field: fe.Field, Reason: fe.Reason,
			Detail: "A field of the request is not valid.",
		})
	case errors.Is(err, library.ErrNotFound), errors.Is(err, findings.ErrNotFound):
		writeProblem(w, r, http.StatusNotFound, "")
	case errors.Is(err, library.ErrVersionMismatch):
		writeProblemCode(w, r, http.StatusPreconditionFailed, codeVersionMismatch,
			"The object was changed in the meantime. Reload it and apply your change again.")
	case errors.Is(err, library.ErrTooMany):
		writeProblemCode(w, r, http.StatusConflict, codeTooManyRecords, "The finding library has the maximum number of templates.")
	case errors.Is(err, library.ErrTooManyTranslations):
		writeProblemCode(w, r, http.StatusConflict, codeTooManyRecords, "The template has the maximum number of translations.")
	case errors.Is(err, library.ErrSourceTranslation):
		writeProblemCode(w, r, http.StatusConflict, codeSourceTranslation,
			"The translation in the template's source language cannot be deleted.")
	case errors.Is(err, library.ErrEvidenceReferences):
		writeProblemCode(w, r, http.StatusConflict, codeEvidenceReferenced,
			"The finding references its evidence. Remove the references before saving it as a template.")
	case errors.Is(err, library.ErrLocaleNotEnabled):
		writeProblemCode(w, r, http.StatusConflict, codeLocaleNotEnabled,
			"The engagement's report language is not enabled for the library.")
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		// The request ended while waiting for a Markdown parse slot.
		writeProblem(w, r, http.StatusServiceUnavailable, "")
	default:
		a.log.ErrorContext(r.Context(), "finding library operation failed", slog.String("error", err.Error()))
		writeProblem(w, r, http.StatusInternalServerError, "")
	}
}

func apiTemplateSummary(s library.Summary) internalapi.TemplateSummary {
	return internalapi.TemplateSummary{
		Id: s.ID, Title: s.Title, SourceLocale: s.SourceLocale, Locales: nonNil(s.Locales),
		Severity: internalapi.Severity(s.Severity), SeveritySource: internalapi.SeveritySource(s.Source),
		Cvss: apiCVSSOrNil(s.CVSS), Cwe: apiCWE(s.CWE), Version: int(s.Version), CreatedAt: s.CreatedAt, UpdatedAt: s.UpdatedAt,
		VulnatrixId: optional(s.VulnatrixID), Retired: optional(s.Retired),
	}
}

func apiTemplate(t library.Template) internalapi.Template {
	trs := make([]internalapi.TemplateTranslation, 0, len(t.Translations))
	for _, tr := range t.Translations {
		trs = append(trs, internalapi.TemplateTranslation{
			Locale: tr.Locale, Title: tr.Title, Description: tr.Description, Impact: tr.Impact,
			Recommendation: tr.Recommendation, References: tr.References,
			Docs: internalapi.FindingDocs{
				Description: tr.Docs.Description, Impact: tr.Docs.Impact,
				Recommendation: tr.Docs.Recommendation, References: tr.Docs.References,
			},
			SourceChanged: tr.SourceChanged,
			UpdatedBy:     internalapi.UserRef{Id: tr.UpdatedBy.ID, DisplayName: tr.UpdatedBy.Name}, UpdatedAt: tr.UpdatedAt,
		})
	}
	return internalapi.Template{
		Id: t.ID, Title: t.Title, SourceLocale: t.SourceLocale, Locales: nonNil(t.Locales),
		Severity: internalapi.Severity(t.Severity), SeveritySource: internalapi.SeveritySource(t.Source),
		SeverityReason: t.SeverityReason, Cvss: apiCVSSOrNil(t.CVSS), Cwe: apiCWE(t.CWE),
		Version: int(t.Version), CreatedAt: t.CreatedAt, UpdatedAt: t.UpdatedAt, Translations: trs,
		CreatedBy: internalapi.UserRef{Id: t.CreatedBy.ID, DisplayName: t.CreatedBy.Name},
		UpdatedBy: internalapi.UserRef{Id: t.UpdatedBy.ID, DisplayName: t.UpdatedBy.Name},
		Vulnatrix: apiTemplateVulnatrix(t.Vulnatrix),
	}
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
