package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/attachments"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/checklist"
	"github.com/synt0x-lab/pentmax/internal/clients"
	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/engagements"
	"github.com/synt0x-lab/pentmax/internal/findings"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/library"
	"github.com/synt0x-lab/pentmax/internal/lifecycle"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/questionnaire"
	"github.com/synt0x-lab/pentmax/internal/remediation"
	"github.com/synt0x-lab/pentmax/internal/reports"
	"github.com/synt0x-lab/pentmax/internal/retest"
	"github.com/synt0x-lab/pentmax/internal/roe"
	"github.com/synt0x-lab/pentmax/internal/sarif"
	"github.com/synt0x-lab/pentmax/internal/scope"
	"github.com/synt0x-lab/pentmax/internal/toolimport"
	"github.com/synt0x-lab/pentmax/internal/vault"
)

// Objects of the scoped-route test: "own" is visible to the test pentester
// (assigned), "foreign" only to admins, "missing" to nobody. scopedItem is
// a scope item of whichever engagement the request names.
var (
	scopedPentester = mustID("01900000-0000-7000-8000-0000000000e1")
	scopedAdmin     = mustID("01900000-0000-7000-8000-0000000000e2")
	scopedOwn       = mustID("01900000-0000-7000-8000-0000000000e3")
	scopedForeign   = mustID("01900000-0000-7000-8000-0000000000e4")
	scopedMissing   = mustID("01900000-0000-7000-8000-0000000000e5")
	scopedItem      = mustID("01900000-0000-7000-8000-0000000000e6")
)

// visible models the SQL predicate: own objects for the assigned pentester,
// every existing object for admins.
func visible(sc policy.InternalScope, oid id.ID) bool {
	switch oid {
	case scopedOwn:
		return sc.All() || sc.UserID == scopedPentester
	case scopedForeign:
		return sc.All()
	default:
		return false
	}
}

// scopedClients, scopedEngagements and scopedScope answer through visible.
type scopedClients struct{ noClients }

func (scopedClients) Get(_ context.Context, sc policy.InternalScope, cid id.ID) (clients.Client, error) {
	if !visible(sc, cid) {
		return clients.Client{}, clients.ErrNotFound
	}
	return clients.Client{ID: cid, Name: "C", Version: 1, Contacts: []clients.Contact{}}, nil
}

type scopedEngagements struct{ noEngagements }

func (scopedEngagements) Get(_ context.Context, sc policy.InternalScope, eid id.ID) (engagements.Engagement, error) {
	if !visible(sc, eid) {
		return engagements.Engagement{}, engagements.ErrNotFound
	}
	return engagements.Engagement{Summary: engagements.Summary{ID: eid, Name: "E", Version: 1}, Team: []engagements.Member{}}, nil
}

type scopedScope struct{}

func (scopedScope) List(_ context.Context, sc policy.InternalScope, eid id.ID) (scope.List, error) {
	if !visible(sc, eid) {
		return scope.List{}, scope.ErrNotFound
	}
	return scope.List{}, nil
}

func (scopedScope) Create(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid id.ID, _ scope.Input) (scope.Item, error) {
	if !visible(sc, eid) {
		return scope.Item{}, scope.ErrNotFound
	}
	return scope.Item{ID: scopedItem, Type: scope.TypeIP, Value: "10.0.0.1", Version: 1}, nil
}

func (scopedScope) Update(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid, sid id.ID, _ uint32, _ scope.Input) (scope.Item, error) {
	if !visible(sc, eid) {
		return scope.Item{}, scope.ErrNotFound
	}
	return scope.Item{ID: sid, Type: scope.TypeIP, Value: "10.0.0.1", Version: 2}, nil
}

func (scopedScope) Delete(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid, _ id.ID, _ uint32) error {
	if !visible(sc, eid) {
		return scope.ErrNotFound
	}
	return nil
}

func (scopedScope) Import(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid id.ID, _ string, dryRun bool) (scope.ImportResult, error) {
	if !visible(sc, eid) {
		return scope.ImportResult{}, scope.ErrNotFound
	}
	return scope.ImportResult{Applied: !dryRun}, nil
}

type scopedFiles struct{}

func (scopedFiles) List(_ context.Context, sc policy.InternalScope, eid id.ID, _ attachments.Owner) ([]attachments.File, error) {
	if !visible(sc, eid) {
		return nil, attachments.ErrNotFound
	}
	return nil, nil
}

func (scopedFiles) Upload(_ context.Context, sc policy.InternalScope, a audit.Actor, eid id.ID, _ attachments.Owner, name string,
	size int64, body io.Reader,
) (attachments.File, error) {
	if !visible(sc, eid) {
		return attachments.File{}, attachments.ErrNotFound
	}
	if _, err := io.Copy(io.Discard, body); err != nil {
		return attachments.File{}, err
	}
	return attachments.File{ID: scopedItem, Filename: name, Size: size, UploadedBy: a.UserID}, nil
}

func (scopedFiles) Open(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid id.ID, _ attachments.Owner, fid id.ID) (*attachments.Download, error) {
	if !visible(sc, eid) {
		return nil, attachments.ErrNotFound
	}
	return attachments.NewDownload(attachments.File{ID: fid, Filename: "a.txt", Size: 1}, strings.NewReader("x"), io.NopCloser(nil)), nil
}

func (scopedFiles) Delete(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid id.ID, _ attachments.Owner, _ id.ID) error {
	if !visible(sc, eid) {
		return attachments.ErrNotFound
	}
	return nil
}

func (scopedFiles) MaxBytes() int64 { return 1 << 20 }

// scopedRules answers the rules-of-engagement routes through visible.
type scopedRules struct{}

func scopedErr(sc policy.InternalScope, eid id.ID) error {
	if !visible(sc, eid) {
		return roe.ErrNotFound
	}
	return nil
}

func (scopedRules) ListAuthorizations(_ context.Context, sc policy.InternalScope, eid id.ID) ([]roe.Authorization, error) {
	return nil, scopedErr(sc, eid)
}

func (scopedRules) CreateAuthorization(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid id.ID, _ roe.AuthorizationInput) (roe.Authorization, error) {
	return roe.Authorization{ID: scopedItem, Version: 1}, scopedErr(sc, eid)
}

func (scopedRules) UpdateAuthorization(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid, aid id.ID, _ uint32,
	_ roe.AuthorizationInput,
) (roe.Authorization, error) {
	return roe.Authorization{ID: aid, Version: 2}, scopedErr(sc, eid)
}

func (scopedRules) DeleteAuthorization(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid, _ id.ID, _ uint32) error {
	return scopedErr(sc, eid)
}

func (scopedRules) ListWindows(_ context.Context, sc policy.InternalScope, eid id.ID) ([]roe.Window, error) {
	return nil, scopedErr(sc, eid)
}

func (scopedRules) CreateWindow(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid id.ID, _ roe.WindowInput) (roe.Window, error) {
	return roe.Window{ID: scopedItem, Version: 1}, scopedErr(sc, eid)
}

func (scopedRules) UpdateWindow(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid, wid id.ID, _ uint32, _ roe.WindowInput) (roe.Window, error) {
	return roe.Window{ID: wid, Version: 2}, scopedErr(sc, eid)
}

func (scopedRules) DeleteWindow(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid, _ id.ID, _ uint32) error {
	return scopedErr(sc, eid)
}

func (scopedRules) ListContacts(_ context.Context, sc policy.InternalScope, eid id.ID) ([]roe.Contact, error) {
	return nil, scopedErr(sc, eid)
}

func (scopedRules) CreateContact(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid id.ID, _ roe.ContactInput) (roe.Contact, error) {
	return roe.Contact{ID: scopedItem, Version: 1}, scopedErr(sc, eid)
}

func (scopedRules) UpdateContact(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid, cid id.ID, _ uint32, _ roe.ContactInput) (roe.Contact, error) {
	return roe.Contact{ID: cid, Version: 2}, scopedErr(sc, eid)
}

func (scopedRules) DeleteContact(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid, _ id.ID, _ uint32) error {
	return scopedErr(sc, eid)
}

// scopedLifecycle answers the lifecycle routes through visible.
type scopedLifecycle struct{}

func (scopedLifecycle) Transition(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid id.ID, _ uint32, _ lifecycle.TransitionInput) error {
	if !visible(sc, eid) {
		return lifecycle.ErrNotFound
	}
	return nil
}

func (scopedLifecycle) Timeline(_ context.Context, sc policy.InternalScope, eid id.ID) ([]lifecycle.Event, error) {
	if !visible(sc, eid) {
		return nil, lifecycle.ErrNotFound
	}
	return nil, nil
}

// Plan and Tombstones are admin-only and take no engagement ID.
func (scopedLifecycle) Plan(context.Context, int) ([]lifecycle.Candidate, error) { return nil, nil }

func (scopedLifecycle) Tombstones(context.Context) ([]lifecycle.TombstoneRecord, error) {
	return nil, nil
}

func (scopedLifecycle) Purge(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid id.ID, _ uint32, _ string) error {
	if !visible(sc, eid) {
		return lifecycle.ErrNotFound
	}
	return nil
}

// scopedSarif answers the SARIF export through visible.
type scopedSarif struct{}

func (scopedSarif) Export(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid id.ID, _ sarif.Options) (sarif.File, error) {
	if !visible(sc, eid) {
		return sarif.File{}, sarif.ErrNotFound
	}
	return sarif.File{Content: []byte("{}")}, nil
}

// scopedFindings answers the finding routes through visible.
type scopedFindings struct{}

func scopedFindingErr(sc policy.InternalScope, eid id.ID) error {
	if !visible(sc, eid) {
		return findings.ErrNotFound
	}
	return nil
}

func (scopedFindings) List(_ context.Context, sc policy.InternalScope, eid id.ID) ([]findings.Summary, error) {
	return nil, scopedFindingErr(sc, eid)
}

func (scopedFindings) Get(_ context.Context, sc policy.InternalScope, eid, fid id.ID) (findings.Finding, error) {
	return findings.Finding{Summary: findings.Summary{ID: fid, Version: 1}}, scopedFindingErr(sc, eid)
}

func (scopedFindings) Create(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid id.ID, _ findings.Input) (findings.Finding, error) {
	return findings.Finding{Summary: findings.Summary{ID: scopedItem, Version: 1}}, scopedFindingErr(sc, eid)
}

func (scopedFindings) Update(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid, fid id.ID, _ uint32, _ findings.Input) (findings.Finding, error) {
	return findings.Finding{Summary: findings.Summary{ID: fid, Version: 2}}, scopedFindingErr(sc, eid)
}

func (scopedFindings) Delete(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid, _ id.ID, _ uint32) error {
	return scopedFindingErr(sc, eid)
}

func (scopedFindings) CreateFromTemplate(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid, _ id.ID) (findings.Finding, error) {
	return findings.Finding{Summary: findings.Summary{ID: scopedItem, Version: 1}}, scopedFindingErr(sc, eid)
}

func (scopedFindings) ChangeStatus(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid, fid id.ID, _ uint32,
	_ findings.StatusInput,
) (findings.Finding, error) {
	return findings.Finding{Summary: findings.Summary{ID: fid, Status: findings.StatusFinal, Version: 2}}, scopedFindingErr(sc, eid)
}

func (scopedFindings) ListComments(_ context.Context, sc policy.InternalScope, eid, _ id.ID) ([]findings.Comment, error) {
	return nil, scopedFindingErr(sc, eid)
}

func (scopedFindings) AddComment(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid, _ id.ID, body string) (findings.Comment, error) {
	return findings.Comment{ID: scopedItem, Body: body}, scopedFindingErr(sc, eid)
}

func (scopedFindings) DeleteComment(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid, _, _ id.ID) error {
	return scopedFindingErr(sc, eid)
}

// scopedLibrary answers saving a finding as a template through visible; the
// rest of the library is organization-wide and not scoped.
type scopedLibrary struct{ noLibrary }

func (scopedLibrary) CreateFromFinding(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid, _ id.ID) (library.Template, error) {
	return library.Template{Summary: library.Summary{ID: scopedItem, Version: 1}}, scopedFindingErr(sc, eid)
}

// scopedEvidence answers the evidence and storage routes through visible.
type scopedEvidence struct{}

func scopedEvidenceErr(sc policy.InternalScope, eid id.ID) error {
	if !visible(sc, eid) {
		return attachments.ErrNotFound
	}
	return nil
}

func (scopedEvidence) ListEvidence(_ context.Context, sc policy.InternalScope, eid, _ id.ID) ([]attachments.Evidence, error) {
	return nil, scopedEvidenceErr(sc, eid)
}

func (scopedEvidence) UploadEvidence(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid, _ id.ID, name string,
	size int64, body io.Reader,
) (attachments.Evidence, error) {
	if err := scopedEvidenceErr(sc, eid); err != nil {
		return attachments.Evidence{}, err
	}
	if _, err := io.Copy(io.Discard, body); err != nil {
		return attachments.Evidence{}, err
	}
	return attachments.Evidence{ID: scopedItem, Number: 1, Filename: name, Size: size, Preview: "not_image", Version: 1}, nil
}

func (scopedEvidence) OpenEvidence(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid, _, vid id.ID, _ bool) (*attachments.Download, error) {
	if err := scopedEvidenceErr(sc, eid); err != nil {
		return nil, err
	}
	return attachments.NewDownload(attachments.File{ID: vid, Filename: "a.png", ContentType: "image/png", Size: 1},
		strings.NewReader("x"), io.NopCloser(nil)), nil
}

func (scopedEvidence) UpdateEvidence(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid, _, vid id.ID, _ uint32,
	caption string,
) (attachments.Evidence, error) {
	return attachments.Evidence{ID: vid, Number: 1, Caption: caption, Version: 2}, scopedEvidenceErr(sc, eid)
}

func (scopedEvidence) ReorderEvidence(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid, _ id.ID, _ []id.ID) ([]attachments.Evidence, error) {
	return nil, scopedEvidenceErr(sc, eid)
}

func (scopedEvidence) DeleteEvidence(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid, _, _ id.ID, _ uint32) error {
	return scopedEvidenceErr(sc, eid)
}

func (scopedEvidence) ListRetestEvidence(_ context.Context, sc policy.InternalScope, eid, _, _ id.ID) ([]attachments.Evidence, error) {
	return nil, scopedEvidenceErr(sc, eid)
}

func (s scopedEvidence) UploadRetestEvidence(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, _, fid id.ID, name string,
	size int64, body io.Reader,
) (attachments.Evidence, error) {
	return s.UploadEvidence(ctx, sc, a, eid, fid, name, size, body)
}

func (s scopedEvidence) OpenRetestEvidence(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, _, fid, vid id.ID,
	preview bool,
) (*attachments.Download, error) {
	return s.OpenEvidence(ctx, sc, a, eid, fid, vid, preview)
}

func (s scopedEvidence) UpdateRetestEvidence(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, _, fid, vid id.ID,
	version uint32, caption string,
) (attachments.Evidence, error) {
	return s.UpdateEvidence(ctx, sc, a, eid, fid, vid, version, caption)
}

func (scopedEvidence) DeleteRetestEvidence(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid, _, _, _ id.ID, _ uint32) error {
	return scopedEvidenceErr(sc, eid)
}

func (scopedEvidence) Storage(_ context.Context, sc policy.InternalScope, eid id.ID) (attachments.Usage, error) {
	return attachments.Usage{Quota: 1 << 30, MaxFile: 1 << 20}, scopedEvidenceErr(sc, eid)
}

// scopedReports answers the report routes through visible.
type scopedReports struct{}

func scopedReportErr(sc policy.InternalScope, eid id.ID) error {
	if !visible(sc, eid) {
		return reports.ErrNotFound
	}
	return nil
}

func (scopedReports) GetSummary(_ context.Context, sc policy.InternalScope, eid id.ID) (reports.Summary, error) {
	return reports.Summary{}, scopedReportErr(sc, eid)
}

func (scopedReports) PutSummary(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid id.ID, _ uint32, body string) (reports.Summary, error) {
	return reports.Summary{Body: body, Version: 1}, scopedReportErr(sc, eid)
}

func (scopedReports) List(_ context.Context, sc policy.InternalScope, eid id.ID) ([]reports.Version, error) {
	return nil, scopedReportErr(sc, eid)
}

func (scopedReports) Get(_ context.Context, sc policy.InternalScope, eid, rid id.ID) (reports.Version, error) {
	return reports.Version{ID: rid, Status: reports.StatusPending, Version: 1}, scopedReportErr(sc, eid)
}

func (scopedReports) Generate(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid id.ID, _ reports.GenerateInput) (reports.Version, error) {
	return reports.Version{ID: scopedItem, Number: 1, Status: reports.StatusPending, Version: 1}, scopedReportErr(sc, eid)
}

func (scopedReports) Finalize(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid, rid id.ID, _ uint32,
	_ reports.FinalizeInput,
) (reports.Version, error) {
	return reports.Version{ID: rid, Status: reports.StatusReady, Version: 2}, scopedReportErr(sc, eid)
}

func (scopedReports) Delete(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid, _ id.ID) error {
	return scopedReportErr(sc, eid)
}

func (scopedReports) Open(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid, _ id.ID) (*attachments.Download, error) {
	if err := scopedReportErr(sc, eid); err != nil {
		return nil, err
	}
	return attachments.NewDownload(attachments.File{
		ID: scopedItem, Filename: "report-v1-en.pdf", ContentType: "application/pdf", Size: 1,
	}, strings.NewReader("x"), io.NopCloser(nil)), nil
}

func (scopedReports) OpenDOCX(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid, _ id.ID) (*attachments.Download, error) {
	if err := scopedReportErr(sc, eid); err != nil {
		return nil, err
	}
	return attachments.NewDownload(attachments.File{
		ID: scopedItem, Filename: "report-v1-en.docx", ContentType: "application/vnd.openxmlformats-officedocument.wordprocessingml.document", Size: 1,
	}, strings.NewReader("x"), io.NopCloser(nil)), nil
}

func (scopedReports) RendererAvailable() bool { return true }

func (scopedReports) Publish(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid, rid id.ID) (reports.Version, error) {
	return reports.Version{ID: rid, Status: reports.StatusReady, Version: 2}, scopedReportErr(sc, eid)
}

func (scopedReports) Withdraw(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid, rid id.ID, _ string) (reports.Version, error) {
	return reports.Version{ID: rid, Status: reports.StatusReady, Version: 2}, scopedReportErr(sc, eid)
}

func (scopedReports) Downloads(_ context.Context, sc policy.InternalScope, eid, _ id.ID) ([]reports.Download, error) {
	return nil, scopedReportErr(sc, eid)
}

func (scopedReports) PortalList(context.Context, policy.PortalScope, id.ID) ([]reports.Published, error) {
	return nil, reports.ErrNotFound
}

func (scopedReports) PortalOpen(context.Context, policy.PortalScope, audit.Actor, id.ID, id.ID) (*attachments.Download, error) {
	return nil, reports.ErrNotFound
}

func (scopedReports) PortalOpenDOCX(context.Context, policy.PortalScope, audit.Actor, id.ID, id.ID) (*attachments.Download, error) {
	return nil, reports.ErrNotFound
}

// Request bodies of the rules-of-engagement and finding fixtures.
const (
	authorizationBody = `{"type":"verbal","granted_by":"Jane Doe, CISO","granted_at":"2026-11-01T10:00:00Z"}`
	windowBody        = `{"starts_at":"2026-12-01T08:00:00Z","ends_at":"2026-12-01T18:00:00Z"}`
	contactBody       = `{"name":"SOC","phone":"+36 1 234 5678"}`
	findingBody       = `{"title":"SQL injection","severity":"high","assets":[{"type":"ip","value":"10.0.0.1"}]}`
)

// scopedFixture is the request a scoped route gets and the status of a
// successful one.
type scopedFixture struct {
	body        string
	contentType string // default application/json when there is a body
	query       string
	ifMatch     string
	status      int
}

// scopedFixtures holds the requests for scoped routes other than plain
// reads (GET answers 200 without a body). A scoped route without a fixture
// fails the test, so a new one cannot be skipped by accident.
var scopedFixtures = map[string]scopedFixture{
	"POST /api/internal/engagements/{id}/scope": {
		body: `{"type":"ip","value":"10.0.0.1","in_scope":true}`, status: http.StatusCreated,
	},
	"PUT /api/internal/engagements/{id}/scope/{itemId}": {
		body: `{"type":"ip","value":"10.0.0.1","in_scope":true}`, ifMatch: `"1"`, status: http.StatusOK,
	},
	"DELETE /api/internal/engagements/{id}/scope/{itemId}": {ifMatch: `"1"`, status: http.StatusNoContent},
	"POST /api/internal/engagements/{id}/scope/import": {
		body: `{"csv":"type,value,in_scope\nip,10.0.0.1,yes\n","dry_run":true}`, status: http.StatusOK,
	},
	patternFileUpload: {
		body: "file content", contentType: "application/octet-stream", query: "?filename=a.txt", status: http.StatusCreated,
	},
	"DELETE /api/internal/engagements/{id}/files/{fileId}": {status: http.StatusNoContent},
	"POST /api/internal/engagements/{id}/authorizations":   {body: authorizationBody, status: http.StatusCreated},
	"PUT /api/internal/engagements/{id}/authorizations/{authorizationId}": {
		body: authorizationBody, ifMatch: `"1"`, status: http.StatusOK,
	},
	"DELETE /api/internal/engagements/{id}/authorizations/{authorizationId}": {ifMatch: `"1"`, status: http.StatusNoContent},
	patternDocumentUpload: {
		body: "signed.pdf", contentType: "application/octet-stream", query: "?filename=signed.pdf", status: http.StatusCreated,
	},
	"DELETE /api/internal/engagements/{id}/authorizations/{authorizationId}/documents/{fileId}": {status: http.StatusNoContent},
	"POST /api/internal/engagements/{id}/testing-windows":                                       {body: windowBody, status: http.StatusCreated},
	"PUT /api/internal/engagements/{id}/testing-windows/{windowId}": {
		body: windowBody, ifMatch: `"1"`, status: http.StatusOK,
	},
	"DELETE /api/internal/engagements/{id}/testing-windows/{windowId}": {ifMatch: `"1"`, status: http.StatusNoContent},
	"POST /api/internal/engagements/{id}/emergency-contacts":           {body: contactBody, status: http.StatusCreated},
	"PUT /api/internal/engagements/{id}/emergency-contacts/{contactId}": {
		body: contactBody, ifMatch: `"1"`, status: http.StatusOK,
	},
	"DELETE /api/internal/engagements/{id}/emergency-contacts/{contactId}": {ifMatch: `"1"`, status: http.StatusNoContent},
	"POST /api/internal/engagements/{id}/transitions": {
		body: `{"to":"scoping"}`, ifMatch: `"1"`, status: http.StatusOK,
	},
	"POST /api/internal/engagements/{id}/findings": {body: findingBody, status: http.StatusCreated},
	"PUT /api/internal/engagements/{id}/findings/{findingId}": {
		body: findingBody, ifMatch: `"1"`, status: http.StatusOK,
	},
	"DELETE /api/internal/engagements/{id}/findings/{findingId}": {ifMatch: `"1"`, status: http.StatusNoContent},
	"POST /api/internal/engagements/{id}/findings/from-template": {
		body: `{"template_id":"` + scopedItem.String() + `"}`, status: http.StatusCreated,
	},
	"POST /api/internal/engagements/{id}/findings/{findingId}/template": {status: http.StatusCreated},
	"POST /api/internal/engagements/{id}/findings/{findingId}/status": {
		body: `{"action":"finalize"}`, ifMatch: `"1"`, status: http.StatusOK,
	},
	"POST /api/internal/engagements/{id}/findings/{findingId}/comments":               {body: `{"body":"Looks good."}`, status: http.StatusCreated},
	"DELETE /api/internal/engagements/{id}/findings/{findingId}/comments/{commentId}": {status: http.StatusNoContent},
	patternEvidenceUpload: {
		body: "screenshot", contentType: "application/octet-stream", query: "?filename=shot.png", status: http.StatusCreated,
	},
	"PUT /api/internal/engagements/{id}/findings/{findingId}/evidence/order": {body: `{"order":[]}`, status: http.StatusOK},
	"PUT /api/internal/engagements/{id}/findings/{findingId}/evidence/{evidenceId}": {
		body: `{"caption":"Login page"}`, ifMatch: `"1"`, status: http.StatusOK,
	},
	"DELETE /api/internal/engagements/{id}/findings/{findingId}/evidence/{evidenceId}": {ifMatch: `"1"`, status: http.StatusNoContent},
	"PUT /api/internal/engagements/{id}/report-summary": {
		body: `{"summary":"We found two issues."}`, ifMatch: `"0"`, status: http.StatusOK,
	},
	"POST /api/internal/engagements/{id}/reports": {
		body: `{"template_version_id":"` + scopedItem.String() + `"}`, status: http.StatusAccepted,
	},
	"DELETE /api/internal/engagements/{id}/reports/{reportId}": {status: http.StatusNoContent},
	"POST /api/internal/engagements/{id}/reports/{reportId}/finalize": {
		body: `{}`, ifMatch: `"2"`, status: http.StatusOK,
	},
	"POST /api/internal/engagements/{id}/reports/{reportId}/publish": {status: http.StatusOK},
	"POST /api/internal/engagements/{id}/reports/{reportId}/withdraw": {
		body: `{"reason":"Wrong client contact."}`, status: http.StatusOK,
	},
	"POST /api/internal/engagements/{id}/questionnaires": {
		body: `{"template_id":"` + scopedItem.String() + `"}`, status: http.StatusCreated,
	},
	"DELETE /api/internal/engagements/{id}/questionnaires/{questionnaireId}": {ifMatch: `"1"`, status: http.StatusNoContent},
	"POST /api/internal/engagements/{id}/questionnaires/{questionnaireId}/return": {
		body: `{"reason":"Please add the staging URL."}`, ifMatch: `"1"`, status: http.StatusOK,
	},
	"POST /api/internal/engagements/{id}/questionnaires/{questionnaireId}/convert": {
		body: `{"items":[{"type":"ip","value":"10.0.0.9","in_scope":true}]}`, ifMatch: `"1"`, status: http.StatusOK,
	},
	"POST /api/internal/engagements/{id}/vault": {
		body: `{"label":"Admin","kind":"password","secret":"s3cret"}`, status: http.StatusCreated,
	},
	"PUT /api/internal/engagements/{id}/vault/{entryId}": {
		body: `{"label":"Admin","kind":"password"}`, ifMatch: `"1"`, status: http.StatusOK,
	},
	"DELETE /api/internal/engagements/{id}/vault/{entryId}":      {ifMatch: `"1"`, status: http.StatusNoContent},
	"POST /api/internal/engagements/{id}/vault/{entryId}/reveal": {status: http.StatusOK},
	"POST /api/internal/engagements/{id}/findings/{findingId}/remediation": {
		body: `{"status":"fix_reported"}`, ifMatch: `"1"`, status: http.StatusOK,
	},
	"POST /api/internal/engagements/{id}/retests": {
		body: `{"finding_ids":["` + scopedItem.String() + `"]}`, status: http.StatusCreated,
	},
	"PUT /api/internal/engagements/{id}/retests/{retestId}": {
		body: `{"finding_ids":["` + scopedItem.String() + `"]}`, ifMatch: `"1"`, status: http.StatusOK,
	},
	"POST /api/internal/engagements/{id}/retests/{retestId}/start":    {body: `{}`, ifMatch: `"1"`, status: http.StatusOK},
	"POST /api/internal/engagements/{id}/retests/{retestId}/decline":  {body: `{"reason":"Not yet."}`, ifMatch: `"1"`, status: http.StatusOK},
	"POST /api/internal/engagements/{id}/retests/{retestId}/cancel":   {body: `{"reason":"Out of time."}`, ifMatch: `"1"`, status: http.StatusOK},
	"POST /api/internal/engagements/{id}/retests/{retestId}/complete": {ifMatch: `"1"`, status: http.StatusOK},
	"PUT /api/internal/engagements/{id}/retests/{retestId}/findings/{findingId}": {
		body: `{"result":"resolved"}`, ifMatch: `"1"`, status: http.StatusOK,
	},
	patternRetestEvidenceUpload: {
		body: "screenshot", contentType: "application/octet-stream", query: "?filename=shot.png", status: http.StatusCreated,
	},
	"PUT /api/internal/engagements/{id}/retests/{retestId}/findings/{findingId}/evidence/{evidenceId}": {
		body: `{"caption":"Fixed"}`, ifMatch: `"1"`, status: http.StatusOK,
	},
	"DELETE /api/internal/engagements/{id}/retests/{retestId}/findings/{findingId}/evidence/{evidenceId}": {
		ifMatch: `"1"`, status: http.StatusNoContent,
	},
	patternImportUpload: {
		body: "<nmaprun/>", contentType: "application/octet-stream", query: "?filename=scan.xml", status: http.StatusCreated,
	},
	"DELETE /api/internal/engagements/{id}/imports/{importId}":     {status: http.StatusNoContent},
	"POST /api/internal/engagements/{id}/imports/{importId}/apply": {body: `{"findings":[0]}`, status: http.StatusOK},
	"POST /api/internal/engagements/{id}/checklists": {
		body: `{"template_id":"` + scopedItem.String() + `"}`, status: http.StatusCreated,
	},
	"DELETE /api/internal/engagements/{id}/checklists/{checklistId}": {status: http.StatusNoContent},
	"PUT /api/internal/engagements/{id}/checklists/{checklistId}/items/{itemId}": {
		body: `{"status":"passed"}`, ifMatch: `"1"`, status: http.StatusOK,
	},
}

// TestScopedRoutesHideForeignObjects requests every route of a scoped
// object kind (routeObjects) with an own, a foreign and a missing object
// (the first path parameter; others get a fixed ID). The pentester gets the
// own object, and the foreign one exactly like the missing one (status and
// body apart from the request ID); the admin gets both existing objects.
// New scoped routes are covered by classifying
// them in routeObjects (and adding a fixture for changes).
// TestScopedRoutesOnTheRealStack (integration) sends the same requests to
// the real services on a real database.
func TestScopedRoutesHideForeignObjects(t *testing.T) {
	t.Parallel()

	const pentesterToken, adminToken = "SCOPEDPENTESTERxxxxxxxxxxxxxxxxxxxxxxxxxxxx", "SCOPEDADMINxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
	sessions := matrixSessions{
		// Recently authenticated: a reveal needs it.
		pentesterToken: {UserID: scopedPentester, Email: "p@example.test", Role: identity.RolePentester, State: identity.StateFull, AuthenticatedAt: time.Now()},
		adminToken:     {UserID: scopedAdmin, Email: "a@example.test", Role: identity.RoleAdmin, State: identity.StateFull, AuthenticatedAt: time.Now()},
	}
	s := New(config.Default().Server, slog.New(slog.DiscardHandler), Options{
		Sessions: sessions, Clients: scopedClients{}, Engagements: scopedEngagements{}, Scope: scopedScope{}, Files: scopedFiles{},
		Rules: scopedRules{}, Lifecycle: scopedLifecycle{}, Findings: scopedFindings{}, Sarif: scopedSarif{}, Evidence: scopedEvidence{},
		Library: scopedLibrary{}, Reports: scopedReports{}, Questionnaires: scopedQuestionnaires{}, Vault: scopedVault{},
		Remediation: scopedRemediation{}, Retests: scopedRetests{}, Imports: scopedImports{}, Checklists: scopedChecklists{}, SPA: testSPA(),
	})

	n := 0
	for _, r := range s.Routes() {
		if !scopedObjectKinds[routeObjects[r.Pattern]] {
			continue
		}
		n++
		method, path, _ := strings.Cut(r.Pattern, " ")
		fx, ok := scopedFixtures[r.Pattern]
		switch {
		case ok:
		case method == http.MethodGet:
			fx = scopedFixture{status: http.StatusOK}
		default:
			t.Fatalf("route %q: add a request fixture to scopedFixtures", r.Pattern)
		}
		request := func(token string, oid id.ID) (int, map[string]any) {
			target := path
			for first := true; strings.Contains(target, "{"); first = false {
				start, end := strings.Index(target, "{"), strings.Index(target, "}")
				param := scopedItem.String()
				if first {
					param = oid.String()
				}
				target = target[:start] + param + target[end+1:]
			}
			req := httptest.NewRequestWithContext(t.Context(), method, target+fx.query, strings.NewReader(fx.body))
			if fx.body != "" {
				ct := fx.contentType
				if ct == "" {
					ct = "application/json"
				}
				req.Header.Set("Content-Type", ct)
			}
			if fx.ifMatch != "" {
				req.Header.Set("If-Match", fx.ifMatch)
			}
			withCookie(token)(req)
			rec := httptest.NewRecorder()
			s.Handler().ServeHTTP(rec, req)
			var body map[string]any
			_ = json.NewDecoder(bytes.NewReader(rec.Body.Bytes())).Decode(&body)
			delete(body, "request_id")
			return rec.Code, body
		}

		if code, body := request(pentesterToken, scopedOwn); code != fx.status {
			t.Errorf("%s: own object as pentester = %d, want %d: %v", r.Pattern, code, fx.status, body)
		}
		fCode, fBody := request(pentesterToken, scopedForeign)
		mCode, mBody := request(pentesterToken, scopedMissing)
		if fCode != http.StatusNotFound || mCode != http.StatusNotFound {
			t.Errorf("%s: foreign = %d, missing = %d, want 404 for both", r.Pattern, fCode, mCode)
		}
		fj, _ := json.Marshal(fBody)
		mj, _ := json.Marshal(mBody)
		if !bytes.Equal(fj, mj) {
			t.Errorf("%s: a foreign object answers differently from a missing one:\n%s\n%s", r.Pattern, fj, mj)
		}
		if code, _ := request(adminToken, scopedForeign); code != fx.status {
			t.Errorf("%s: foreign object as admin = %d, want %d", r.Pattern, code, fx.status)
		}
	}
	if n == 0 {
		t.Fatal("no scoped routes found")
	}
	for pattern := range scopedFixtures {
		if !scopedObjectKinds[routeObjects[pattern]] {
			t.Errorf("scopedFixtures lists %q, which is not a scoped route", pattern)
		}
	}
}

// scopedRemediation answers through visible.
type scopedRemediation struct{ noRemediation }

func (scopedRemediation) Get(_ context.Context, sc policy.InternalScope, eid, fid id.ID) (remediation.Remediation, error) {
	if !visible(sc, eid) {
		return remediation.Remediation{}, remediation.ErrNotFound
	}
	return remediation.Remediation{FindingID: fid, Status: remediation.StatusOpen, Version: 1}, nil
}

func (scopedRemediation) Change(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid, fid id.ID, _ uint32,
	_ remediation.Input,
) (remediation.Remediation, error) {
	if !visible(sc, eid) {
		return remediation.Remediation{}, remediation.ErrNotFound
	}
	return remediation.Remediation{FindingID: fid, Status: remediation.StatusFixReported, Version: 2}, nil
}

// scopedRetests answers through visible.
type scopedRetests struct{ noRetests }

func scopedRetest(sc policy.InternalScope, eid, rid id.ID, st retest.State, version uint32) (retest.Retest, error) {
	if !visible(sc, eid) {
		return retest.Retest{}, retest.ErrNotFound
	}
	return retest.Retest{ID: rid, Number: 1, State: st, RequestedVia: retest.SurfaceInternal, Version: version}, nil
}

func (scopedRetests) List(_ context.Context, sc policy.InternalScope, eid id.ID) ([]retest.Retest, error) {
	if !visible(sc, eid) {
		return nil, retest.ErrNotFound
	}
	return nil, nil
}

func (scopedRetests) Published(_ context.Context, sc policy.InternalScope, eid id.ID) ([]retest.Published, error) {
	if !visible(sc, eid) {
		return nil, retest.ErrNotFound
	}
	return nil, nil
}

func (scopedRetests) Get(_ context.Context, sc policy.InternalScope, eid, rid id.ID) (retest.Retest, error) {
	return scopedRetest(sc, eid, rid, retest.StateRequested, 1)
}

func (scopedRetests) Create(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid id.ID, _ retest.Input) (retest.Retest, error) {
	return scopedRetest(sc, eid, scopedItem, retest.StateRequested, 1)
}

func (scopedRetests) Update(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid, rid id.ID, _ uint32, _ retest.Input) (retest.Retest, error) {
	return scopedRetest(sc, eid, rid, retest.StateRequested, 2)
}

func (scopedRetests) Start(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid, rid id.ID, _ uint32, _ retest.StartInput) (retest.Retest, error) {
	return scopedRetest(sc, eid, rid, retest.StateInProgress, 2)
}

func (scopedRetests) Decline(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid, rid id.ID, _ uint32, _ string) (retest.Retest, error) {
	return scopedRetest(sc, eid, rid, retest.StateDeclined, 2)
}

func (scopedRetests) Cancel(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid, rid id.ID, _ uint32, _ string) (retest.Retest, error) {
	return scopedRetest(sc, eid, rid, retest.StateCancelled, 3)
}

func (scopedRetests) Complete(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid, rid id.ID, _ uint32) (retest.Retest, error) {
	return scopedRetest(sc, eid, rid, retest.StateCompleted, 3)
}

func (scopedRetests) SetResult(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid, _, fid id.ID, _ uint32,
	_ retest.ResultInput,
) (retest.Finding, error) {
	if !visible(sc, eid) {
		return retest.Finding{}, retest.ErrNotFound
	}
	return retest.Finding{ID: fid, Result: retest.ResultResolved, Version: 2}, nil
}

// scopedImports answers through visible.
type scopedImports struct{}

func scopedImportPreview(sc policy.InternalScope, eid, iid id.ID) (toolimport.Preview, error) {
	if !visible(sc, eid) {
		return toolimport.Preview{}, toolimport.ErrNotFound
	}
	return toolimport.Preview{Summary: toolimport.Summary{
		ID: iid, Tool: toolimport.ToolNmap, Filename: "scan.xml", CreatedBy: toolimport.Ref{ID: scopedPentester},
	}}, nil
}

func (scopedImports) List(_ context.Context, sc policy.InternalScope, eid id.ID) ([]toolimport.Summary, error) {
	if !visible(sc, eid) {
		return nil, toolimport.ErrNotFound
	}
	return nil, nil
}

func (scopedImports) Create(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid id.ID, _ string, body io.Reader) (toolimport.Preview, error) {
	_, _ = io.Copy(io.Discard, body)
	return scopedImportPreview(sc, eid, scopedItem)
}

func (scopedImports) Get(_ context.Context, sc policy.InternalScope, eid, iid id.ID) (toolimport.Preview, error) {
	return scopedImportPreview(sc, eid, iid)
}

func (scopedImports) Discard(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid, _ id.ID) error {
	if !visible(sc, eid) {
		return toolimport.ErrNotFound
	}
	return nil
}

func (scopedImports) Apply(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid, _ id.ID, _ toolimport.Selection) (toolimport.Applied, error) {
	if !visible(sc, eid) {
		return toolimport.Applied{}, toolimport.ErrNotFound
	}
	return toolimport.Applied{FindingIDs: []id.ID{scopedItem}}, nil
}

func (scopedImports) MaxBytes() int64 { return 1 << 20 }

// scopedVault answers through visible.
type scopedVault struct{ noVault }

func scopedVaultEntry(vid id.ID) vault.Entry {
	return vault.Entry{ID: vid, Label: "Admin", Kind: "password", CreatedVia: vault.ViaInternal, Version: 1}
}

func (scopedVault) List(_ context.Context, sc policy.InternalScope, eid id.ID) ([]vault.Entry, error) {
	if !visible(sc, eid) {
		return nil, vault.ErrNotFound
	}
	return nil, nil
}

func (scopedVault) Get(_ context.Context, sc policy.InternalScope, eid, vid id.ID) (vault.Entry, error) {
	if !visible(sc, eid) {
		return vault.Entry{}, vault.ErrNotFound
	}
	return scopedVaultEntry(vid), nil
}

func (scopedVault) Create(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid id.ID, _ vault.Input) (vault.Entry, error) {
	if !visible(sc, eid) {
		return vault.Entry{}, vault.ErrNotFound
	}
	return scopedVaultEntry(scopedItem), nil
}

func (scopedVault) Update(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid, vid id.ID, _ uint32, _ vault.Input) (vault.Entry, error) {
	if !visible(sc, eid) {
		return vault.Entry{}, vault.ErrNotFound
	}
	return scopedVaultEntry(vid), nil
}

func (scopedVault) Delete(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid, _ id.ID, _ uint32) error {
	if !visible(sc, eid) {
		return vault.ErrNotFound
	}
	return nil
}

func (scopedVault) Reveal(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid, _ id.ID) (config.Secret, error) {
	if !visible(sc, eid) {
		return config.Secret{}, vault.ErrNotFound
	}
	return config.NewSecret("s3cret"), nil
}

// scopedQuestionnaires answers through visible.
type scopedQuestionnaires struct{ noQuestionnaires }

func scopedQuestionnaire(qid id.ID) questionnaire.Questionnaire {
	return questionnaire.Questionnaire{
		Summary: questionnaire.Summary{ID: qid, Title: "Q", State: questionnaire.StateSubmitted, Version: 1},
		Schema:  "{}", Answers: "{}",
	}
}

func (scopedQuestionnaires) List(_ context.Context, sc policy.InternalScope, eid id.ID) ([]questionnaire.Summary, error) {
	if !visible(sc, eid) {
		return nil, questionnaire.ErrNotFound
	}
	return nil, nil
}

func (scopedQuestionnaires) Get(_ context.Context, sc policy.InternalScope, eid, qid id.ID) (questionnaire.Questionnaire, error) {
	if !visible(sc, eid) {
		return questionnaire.Questionnaire{}, questionnaire.ErrNotFound
	}
	return scopedQuestionnaire(qid), nil
}

func (scopedQuestionnaires) Send(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid, _ id.ID) (questionnaire.Questionnaire, error) {
	if !visible(sc, eid) {
		return questionnaire.Questionnaire{}, questionnaire.ErrNotFound
	}
	return scopedQuestionnaire(scopedItem), nil
}

func (scopedQuestionnaires) Delete(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid, _ id.ID, _ uint32) error {
	if !visible(sc, eid) {
		return questionnaire.ErrNotFound
	}
	return nil
}

func (scopedQuestionnaires) Return(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid, qid id.ID, _ uint32, _ string) (questionnaire.Questionnaire, error) {
	if !visible(sc, eid) {
		return questionnaire.Questionnaire{}, questionnaire.ErrNotFound
	}
	return scopedQuestionnaire(qid), nil
}

func (scopedQuestionnaires) Proposals(_ context.Context, sc policy.InternalScope, eid, _ id.ID) ([]questionnaire.Proposal, error) {
	if !visible(sc, eid) {
		return nil, questionnaire.ErrNotFound
	}
	return nil, nil
}

func (scopedQuestionnaires) Convert(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid, _ id.ID, _ uint32, items []scope.Input) (questionnaire.ConvertResult, error) {
	if !visible(sc, eid) {
		return questionnaire.ConvertResult{}, questionnaire.ErrNotFound
	}
	return questionnaire.ConvertResult{Added: len(items), Version: 2}, nil
}

// scopedChecklists answers through visible.
type scopedChecklists struct{ noChecklists }

func scopedRun(sc policy.InternalScope, eid id.ID) (checklist.RunDetail, error) {
	if !visible(sc, eid) {
		return checklist.RunDetail{}, checklist.ErrNotFound
	}
	return checklist.RunDetail{Run: checklist.Run{ID: scopedItem, Name: "C", CreatedBy: checklist.Ref{ID: scopedPentester}}}, nil
}

func (scopedChecklists) ListRuns(_ context.Context, sc policy.InternalScope, eid id.ID) ([]checklist.Run, error) {
	if !visible(sc, eid) {
		return nil, checklist.ErrNotFound
	}
	return nil, nil
}

func (scopedChecklists) GetRun(_ context.Context, sc policy.InternalScope, _, eid, _ id.ID) (checklist.RunDetail, error) {
	return scopedRun(sc, eid)
}

func (scopedChecklists) CreateRun(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid, _ id.ID, _ string) (checklist.RunDetail, error) {
	return scopedRun(sc, eid)
}

func (scopedChecklists) DeleteRun(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid, _ id.ID) error {
	_, err := scopedRun(sc, eid)
	return err
}

func (scopedChecklists) UpdateItem(_ context.Context, sc policy.InternalScope, _ audit.Actor, eid, _, _ id.ID, _ uint32,
	_ checklist.ItemInput,
) (checklist.RunDetail, error) {
	return scopedRun(sc, eid)
}
