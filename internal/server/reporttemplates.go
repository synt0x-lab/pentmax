package server

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/synt0x-lab/pentmax/internal/api/internalapi"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/render"
	"github.com/synt0x-lab/pentmax/internal/report"
	"github.com/synt0x-lab/pentmax/internal/templates"
)

// ReportTemplateAdmin manages report templates (templates.Service). Every route is for admins.
type ReportTemplateAdmin interface {
	List(ctx context.Context) ([]templates.Template, error)
	Create(ctx context.Context, a audit.Actor, zipFile []byte) (templates.Version, error)
	AddVersion(ctx context.Context, a audit.Actor, tid id.ID, zipFile []byte) (templates.Version, error)
	Delete(ctx context.Context, a audit.Actor, tid, vid id.ID) error
	Open(ctx context.Context, tid, vid id.ID) (templates.Version, map[string][]byte, error)
	RecordDownload(ctx context.Context, a audit.Actor, v templates.Version)
	Preview(ctx context.Context, tid, vid id.ID, locale string, format render.Format, dst io.Writer) (templates.Version, error)
	MaxBytes() int64
	PreviewAvailable() bool
}

// noReportTemplates is used without a database (unit tests).
type noReportTemplates struct{}

func (noReportTemplates) List(context.Context) ([]templates.Template, error) { return nil, nil }

func (noReportTemplates) Create(context.Context, audit.Actor, []byte) (templates.Version, error) {
	return templates.Version{}, templates.ErrNotFound
}

func (noReportTemplates) AddVersion(context.Context, audit.Actor, id.ID, []byte) (templates.Version, error) {
	return templates.Version{}, templates.ErrNotFound
}

func (noReportTemplates) Delete(context.Context, audit.Actor, id.ID, id.ID) error {
	return templates.ErrNotFound
}

func (noReportTemplates) Open(context.Context, id.ID, id.ID) (templates.Version, map[string][]byte, error) {
	return templates.Version{}, nil, templates.ErrNotFound
}

func (noReportTemplates) RecordDownload(context.Context, audit.Actor, templates.Version) {}

func (noReportTemplates) Preview(context.Context, id.ID, id.ID, string, render.Format, io.Writer) (templates.Version, error) {
	return templates.Version{}, templates.ErrNotFound
}

func (noReportTemplates) MaxBytes() int64        { return 0 }
func (noReportTemplates) PreviewAvailable() bool { return false }

// Upload routes of report templates: raw ZIP bodies.
const (
	patternReportTemplateUpload = "POST /api/internal/report-templates"
	patternReportTemplateNew    = "POST /api/internal/report-templates/{templateId}/versions"
)

// Problem codes of report templates.
const (
	codeTemplateInvalid       = "template_invalid"
	codeTemplateNameTaken     = "template_name_taken"
	codeTemplateNameMismatch  = "template_name_mismatch"
	codeTemplateDuplicate     = "template_duplicate"
	codeTemplateBuiltin       = "template_builtin"
	codeTemplateInUse         = "template_version_in_use"
	codeTemplateUnavailable   = "template_unavailable"
	codeRenderFailed          = "render_failed"
	codeRendererUnavailable   = "renderer_unavailable"
	codeRendererNotConfigured = "renderer_not_configured"
	// maxProblemsShown bounds the problems of a refused upload.
	maxProblemsShown = 100
)

// reportTemplatesAPI implements /report-templates.
type reportTemplatesAPI struct {
	templates ReportTemplateAdmin
	// files extends the read/write deadlines of uploads and previews
	// (uploads.timeout).
	files *filesAPI
	log   *slog.Logger
}

func (a *reportTemplatesAPI) list(w http.ResponseWriter, r *http.Request) {
	ts, err := a.templates.List(r.Context())
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	out := internalapi.ReportTemplateList{
		Items: make([]internalapi.ReportTemplate, 0, len(ts)), MaxBytes: a.templates.MaxBytes(),
		PreviewAvailable: a.templates.PreviewAvailable(),
	}
	for _, t := range ts {
		item := internalapi.ReportTemplate{Id: t.ID, Name: t.Name, Builtin: t.Builtin, Versions: make([]internalapi.ReportTemplateVersion, 0, len(t.Versions))}
		for _, v := range t.Versions {
			item.Versions = append(item.Versions, apiTemplateVersion(v))
		}
		out.Items = append(out.Items, item)
	}
	writeJSON(w, http.StatusOK, out)
}

// upload reads the raw ZIP body (bounded by the template limit) and passes
// it to store.
func (a *reportTemplatesAPI) upload(w http.ResponseWriter, r *http.Request, store func([]byte) (templates.Version, error)) {
	limit := a.templates.MaxBytes()
	switch {
	case r.ContentLength < 0:
		writeProblem(w, r, http.StatusLengthRequired, "The upload needs a Content-Length.")
		return
	case r.ContentLength > limit:
		writeProblem(w, r, http.StatusRequestEntityTooLarge, "The file is larger than the upload limit.")
		return
	}
	a.files.extendDeadlines(w)
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeProblem(w, r, http.StatusRequestEntityTooLarge, "The file is larger than the upload limit.")
			return
		}
		writeProblemCode(w, r, http.StatusBadRequest, codeIncompleteUpload, "The upload did not match its declared length.")
		return
	}
	if int64(len(body)) != r.ContentLength {
		writeProblemCode(w, r, http.StatusBadRequest, codeIncompleteUpload, "The upload did not match its declared length.")
		return
	}
	v, err := store(body)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, apiTemplateVersion(v))
}

func (a *reportTemplatesAPI) create(w http.ResponseWriter, r *http.Request) {
	a.upload(w, r, func(b []byte) (templates.Version, error) {
		return a.templates.Create(r.Context(), actorOf(r), b)
	})
}

func (a *reportTemplatesAPI) addVersion(w http.ResponseWriter, r *http.Request, tid id.ID) {
	a.upload(w, r, func(b []byte) (templates.Version, error) {
		return a.templates.AddVersion(r.Context(), actorOf(r), tid, b)
	})
}

func (a *reportTemplatesAPI) delete(w http.ResponseWriter, r *http.Request, tid, vid id.ID) {
	if err := a.templates.Delete(r.Context(), actorOf(r), tid, vid); err != nil {
		a.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *reportTemplatesAPI) download(w http.ResponseWriter, r *http.Request, tid, vid id.ID) {
	v, files, err := a.templates.Open(r.Context(), tid, vid)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	var buf bytes.Buffer
	if err := templates.WriteZip(&buf, files); err != nil {
		a.writeError(w, r, err)
		return
	}
	a.templates.RecordDownload(r.Context(), actorOf(r), v)
	a.send(w, r, "application/zip", v.Name+"-v"+strconv.Itoa(v.Number)+".zip", buf.Bytes())
}

func (a *reportTemplatesAPI) preview(w http.ResponseWriter, r *http.Request, tid, vid id.ID) {
	var req internalapi.ReportTemplatePreviewRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	format := render.FormatPDF
	if req.Format != nil {
		if !req.Format.Valid() {
			writeProblem(w, r, http.StatusBadRequest, "The request body is not valid.")
			return
		}
		format = render.Format(*req.Format)
	}
	if !validLength(req.Locale, 2, 35) {
		writeProblem(w, r, http.StatusBadRequest, "The request body is not valid.")
		return
	}
	a.files.extendDeadlines(w)
	var out bytes.Buffer
	v, err := a.templates.Preview(r.Context(), tid, vid, req.Locale, format, &out)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	a.send(w, r, format.ContentType(), v.Name+"-v"+strconv.Itoa(v.Number)+"-preview-"+req.Locale+"."+string(format), out.Bytes())
}

// send writes a generated file as a download (never rendered in place).
func (a *reportTemplatesAPI) send(w http.ResponseWriter, r *http.Request, contentType, name string, content []byte) {
	h := w.Header()
	h.Set("Content-Type", contentType)
	h.Set("Content-Length", strconv.Itoa(len(content)))
	h.Set("Content-Disposition", contentDisposition(name))
	h.Set("Content-Security-Policy", downloadCSP)
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	if _, err := w.Write(content); err != nil {
		a.log.WarnContext(r.Context(), "template download aborted", slog.String("error", err.Error()))
	}
}

func (a *reportTemplatesAPI) writeError(w http.ResponseWriter, r *http.Request, err error) {
	var ie *templates.InvalidError
	var de *templates.DuplicateError
	var re *render.Error
	var te *report.TemplateError
	switch {
	case errors.As(err, &ie):
		ps := ie.Problems
		if len(ps) > maxProblemsShown {
			ps = ps[:maxProblemsShown]
		}
		writeProblemDetails(w, r, problem{
			Status: http.StatusBadRequest, Code: codeTemplateInvalid, Problems: apiProblems(ps),
			Detail: "The template is not valid. Fix the listed problems and upload it again.",
		})
	case errors.As(err, &de):
		writeProblemDetails(w, r, problem{
			Status: http.StatusConflict, Code: codeTemplateDuplicate, Number: de.Number,
			Detail: "The template is identical to an existing version.",
		})
	case errors.Is(err, templates.ErrNameTaken):
		writeProblemCode(w, r, http.StatusConflict, codeTemplateNameTaken,
			"A template with this name exists. Upload a new version of it, or choose another name in template.json.")
	case errors.Is(err, templates.ErrNameMismatch):
		writeProblemCode(w, r, http.StatusConflict, codeTemplateNameMismatch,
			"The name in template.json is not the name of this template.")
	case errors.Is(err, templates.ErrBuiltin):
		writeProblemCode(w, r, http.StatusConflict, codeTemplateBuiltin,
			"Built-in templates ship with pentmax and cannot be changed or deleted. Download one to start your own template.")
	case errors.Is(err, templates.ErrInUse):
		writeProblemCode(w, r, http.StatusConflict, codeTemplateInUse,
			"A report was rendered with this version. Deleting it would make that report impossible to reproduce.")
	case errors.Is(err, templates.ErrNotFound):
		writeProblem(w, r, http.StatusNotFound, "")
	case errors.Is(err, templates.ErrUnknownLocale):
		writeProblemDetails(w, r, problem{
			Status: http.StatusBadRequest, Code: codeInvalidField, Field: "locale", Reason: "unknown_locale",
			Detail: "The locale is not a configured report locale.",
		})
	case errors.Is(err, templates.ErrCorrupt):
		writeProblemCode(w, r, http.StatusInternalServerError, codeTemplateUnavailable,
			"The stored template is missing or changed.")
	case errors.Is(err, templates.ErrNoRenderer):
		writeProblemCode(w, r, http.StatusServiceUnavailable, codeRendererNotConfigured, "No renderer is configured.")
	case errors.Is(err, report.ErrTooLarge):
		writeProblemDetails(w, r, problem{
			Status: http.StatusUnprocessableEntity, Code: codeRenderFailed, Reason: render.CodeBundleTooLarge,
			Detail: "The template and the sample data exceed the renderer's bundle limit.",
		})
	case errors.As(err, &te):
		a.log.ErrorContext(r.Context(), "stored template is not renderable", slog.String("error", err.Error()))
		writeProblemCode(w, r, http.StatusInternalServerError, codeTemplateUnavailable, "The stored template is missing or changed.")
	case errors.As(err, &re):
		if re.Temporary() || re.Code == render.CodeUnauthorized {
			writeProblemDetails(w, r, problem{
				Status: http.StatusServiceUnavailable, Code: codeRendererUnavailable, Reason: re.Code,
				Detail: "The renderer is busy or unreachable. Try again.",
			})
			return
		}
		writeProblemDetails(w, r, problem{
			Status: http.StatusUnprocessableEntity, Code: codeRenderFailed, Reason: re.Code, Diagnostics: re.Diagnostics,
			Detail: "The template does not render with the sample data.",
		})
	default:
		a.log.ErrorContext(r.Context(), "report template operation failed", slog.String("error", err.Error()))
		writeProblem(w, r, http.StatusInternalServerError, "")
	}
}

func apiProblems(ps []templates.Problem) []internalapi.TemplateProblem {
	out := make([]internalapi.TemplateProblem, 0, len(ps))
	for _, p := range ps {
		ap := internalapi.TemplateProblem{Message: p.Message}
		if p.File != "" {
			ap.File = pointerTo(p.File)
		}
		if p.Line > 0 {
			ap.Line = pointerTo(p.Line)
		}
		out = append(out, ap)
	}
	return out
}

func apiTemplateVersion(v templates.Version) internalapi.ReportTemplateVersion {
	out := internalapi.ReportTemplateVersion{
		Id: v.ID, TemplateId: v.TemplateID, Name: v.Name, Number: v.Number, Title: v.Title, Description: v.Description,
		Sha256: hex.EncodeToString(v.SHA256), Size: v.Size, Files: v.Files, Locales: v.Locales, DataSchema: v.DataSchema, Kind: internalapi.ReportKind(v.Kind),
		Warnings: apiProblems(v.Warnings), Builtin: v.Builtin, UploaderName: v.UploaderName, CreatedAt: v.CreatedAt,
		InUse: v.InUse,
	}
	if v.UploadedBy.Valid {
		out.UploadedBy = pointerTo(v.UploadedBy.ID)
	}
	switch {
	case v.Builtin:
		out.DeleteBlocked = pointerTo(internalapi.Builtin)
	case v.InUse:
		out.DeleteBlocked = pointerTo(internalapi.InUse)
	}
	return out
}
