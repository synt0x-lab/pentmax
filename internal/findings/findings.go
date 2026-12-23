// Package findings manages the findings of engagements:
// their Markdown content with stored document trees and their
// affected assets, which are checked against the engagement's scope. An
// asset outside the scope raises a warning that must be acknowledged with a
// reason, like a lifecycle transition; the acknowledgement is
// recorded on the engagement timeline.
package findings

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/cvss"
	"github.com/synt0x-lab/pentmax/internal/cwe"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/lifecycle"
	"github.com/synt0x-lab/pentmax/internal/markdown"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/scope"
)

// Limits, in characters where they are lengths (the API spec states the
// same).
const (
	MaxTitle    = 300
	MaxMarkdown = 30000
	MaxAssets   = 100
	MaxFindings = 2000
)

// MaxSeverityReason is the length of an override's reason, in characters.
const MaxSeverityReason = 2000

// Severity is the severity of a finding: the rating of its CVSS score, or
// set by hand.
type Severity string

// The severities, from lowest to highest.
const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// Severities lists the severities from lowest to highest.
var Severities = []Severity{SeverityInfo, SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical}

// SeverityOf returns the severity a CVSS rating stands for; a score of 0.0
// (rating none) is informational.
func SeverityOf(r cvss.Rating) Severity {
	switch r {
	case cvss.RatingCritical:
		return SeverityCritical
	case cvss.RatingHigh:
		return SeverityHigh
	case cvss.RatingMedium:
		return SeverityMedium
	case cvss.RatingLow:
		return SeverityLow
	default:
		return SeverityInfo
	}
}

// Source tells where a finding's severity comes from.
type Source string

// The sources. A manual severity on a finding with a CVSS vector is an
// override and carries a reason.
const (
	SourceCVSS   Source = "cvss"
	SourceManual Source = "manual"
)

// Scope warning codes of affected assets. In a WarningsError and in an
// acknowledgement they carry the asset's position: "asset.out_of_scope@2".
const (
	WarnAssetOutOfScope = "asset.out_of_scope"
	WarnAssetNotInScope = "asset.not_in_scope"
)

var (
	// ErrNotFound means there is no such engagement or finding within the
	// scope.
	ErrNotFound = errors.New("finding not found")
	// ErrVersionMismatch means the finding changed since the caller read it.
	ErrVersionMismatch = errors.New("the finding was changed in the meantime")
	// ErrTooMany means the engagement has MaxFindings findings.
	ErrTooMany = errors.New("the engagement has too many findings")
	// ErrTemplateNotFound means there is no such finding template.
	ErrTemplateNotFound = errors.New("finding template not found")
	// ErrPublished means a published report version contains the finding:
	// it cannot be deleted while the client sees it.
	ErrPublished = errors.New("a published report contains the finding")
	// ErrLocked means the finding is in review or final: its content,
	// assets and evidence do not change until it is back in draft.
	ErrLocked = errors.New("the finding is in review or final")
)

// Field error reasons (stable, part of the API). Asset fields add the
// reasons of the scope parser (scope.Reason*).
const (
	ReasonRequired        = "required"
	ReasonInvalid         = "invalid"
	ReasonTooLong         = "too_long"
	ReasonUnknownSeverity = "unknown_severity"
	ReasonDuplicate       = "duplicate"
	ReasonTooMany         = "too_many"
	// ReasonNotApplicable: a severity reason without an override.
	ReasonNotApplicable = "not_applicable"
	// ReasonUnknownEvidence: a Markdown field references an evidence
	// number the finding does not have.
	ReasonUnknownEvidence = "unknown_evidence"
)

// FieldError rejects an input field. Asset fields are named
// "assets[i].type", "assets[i].value" or "assets[i].ports".
type FieldError struct{ Field, Reason string }

func (e *FieldError) Error() string { return e.Field + ": " + e.Reason }

func fieldErr(field, reason string) *FieldError { return &FieldError{Field: field, Reason: reason} }

// WarningsError means the change raises scope warnings that the request did
// not acknowledge exactly. Warnings are the ones raised now, sorted.
type WarningsError struct{ Warnings []string }

func (e *WarningsError) Error() string {
	return "unacknowledged warnings: " + strings.Join(e.Warnings, ",")
}

// AssetInput is an affected asset as entered.
type AssetInput struct {
	Type, Value, Ports string
}

// Input is a new finding or the replacement of one.
type Input struct {
	Title string
	// Severity may be empty when CVSS is set: it is then derived.
	Severity string
	// CVSS is a CVSS 3.1 or 4.0 vector, or empty.
	CVSS string
	// SeverityReason justifies a severity that differs from the CVSS
	// rating; it must be empty otherwise.
	SeverityReason string
	// CWE is the number of the finding's CWE: 0 is none, nil keeps the
	// stored one (none for a new finding). See SettleCWE.
	CWE                                             *int
	Description, Impact, Recommendation, References string
	Assets                                          []AssetInput
	// Acknowledge must list exactly the scope warnings the change raises.
	Acknowledge []string
	// Reason is required when warnings are acknowledged.
	Reason string
	// TranslationNeeded sets or clears the flag of a finding copied from an
	// untranslated template; nil keeps it. Only an update of a
	// copy may set it.
	TranslationNeeded *bool
}

// Docs are the document trees of a finding's Markdown fields.
type Docs struct {
	Description    markdown.Node `json:"description"`
	Impact         markdown.Node `json:"impact"`
	Recommendation markdown.Node `json:"recommendation"`
	References     markdown.Node `json:"references"`
}

// Asset is an affected asset with its relation to the current scope.
type Asset struct {
	Type  scope.Type
	Value string
	Ports string
	// Coverage is scope.CoverageIn, CoverageOut or CoverageNone, computed
	// against the scope as it is now.
	Coverage string
	// Acknowledged: the asset's current scope warning was acknowledged.
	Acknowledged bool
}

// Ref names a user.
type Ref struct {
	ID   id.ID
	Name string
}

// Summary is a finding in a list.
type Summary struct {
	ID       id.ID
	Title    string
	Severity Severity
	// Source is where the severity comes from.
	Source Source
	// CVSS is the scored vector, nil without one. Its score is the one
	// stored when the finding was saved.
	CVSS *cvss.Score
	// CWE is the weakness the finding is an instance of, nil without one.
	CWE        *cwe.Entry
	AssetCount int
	// TranslationNeeded: the finding was copied from a template without a
	// translation in the engagement's locale, and nobody has marked it
	// translated yet.
	TranslationNeeded bool
	// Status is draft, in review or final; Approved marks a
	// final finding approved by a reviewer.
	Status   Status
	Approved bool
	// RemediationStatus is the finding's remediation status.
	RemediationStatus string
	CommentCount      int
	Version           uint32
	CreatedAt         time.Time
	UpdatedAt         time.Time
}

// TemplateCopy records the library template a finding was copied from.
type TemplateCopy struct {
	// ID is the template, nil once it was deleted.
	ID *id.ID
	// Version is the template version that was copied.
	Version uint32
	// Locale is the locale of the copied translation: the engagement's
	// report locale, or en when that translation was missing.
	Locale string
}

// Finding is a finding with its content.
type Finding struct {
	Summary
	// SeverityReason justifies an override, empty otherwise.
	SeverityReason                                  string
	Description, Impact, Recommendation, References string
	Docs                                            Docs
	Assets                                          []Asset
	CreatedBy, UpdatedBy                            Ref
	// Template is set for a finding copied from the library.
	Template *TemplateCopy
	// Submitted is set while the finding is in review and stays with the
	// final finding it led to; Finalized is set for a final finding: the
	// approver when Approved.
	Submitted, Finalized *Stamp
	// Editors are the users who changed the content, in the order of their
	// first change. With review required, none of them may approve.
	Editors []Ref
	// ImportKey names the tool issue the finding was imported from
	// ("nessus:19506"); empty for a finding that was not.
	ImportKey string
	// Vulnatrix is set for a finding created from a template that was
	// imported from Vulnatrix. Internal: no report and no portal shows it.
	Vulnatrix *Origin
}

// Stamp records who did something and when.
type Stamp struct {
	By Ref
	At time.Time
}

// BlobRemover removes the stored blobs of deleted files
// (attachments.Service).
type BlobRemover interface {
	RemoveBlobs(ctx context.Context, fids []id.ID, why string)
}

// Service stores findings through the query scope.
type Service struct {
	q     *store.Queries
	audit audit.Auditor
	keys  *audit.Keyring
	blobs BlobRemover
	now   func() time.Time
}

// Options are the dependencies of a Service.
type Options struct {
	DB    *sql.DB
	Audit audit.Auditor
	// Keys make the MAC of an acknowledgement reason in the audit log.
	Keys *audit.Keyring
	// Blobs removes the files of a deleted finding's evidence right after
	// the commit; nil leaves them to the orphan sweeper.
	Blobs BlobRemover
	// Now is the clock (tests); nil is time.Now.
	Now func() time.Time
}

// New returns a findings service.
func New(o Options) *Service {
	now := o.Now
	if now == nil {
		now = time.Now
	}
	return &Service{q: store.New(o.DB), audit: o.Audit, keys: o.Keys, blobs: o.Blobs, now: now}
}

// rank orders severities, highest first in lists.
func rank(s Severity) int { return slices.Index(Severities, s) }

// List returns the findings of an engagement within the scope, highest
// severity first, then oldest first.
func (s *Service) List(ctx context.Context, sc policy.InternalScope, eid id.ID) ([]Summary, error) {
	if err := checkEngagement(ctx, s.q, sc, eid); err != nil {
		return nil, err
	}
	rows, err := s.q.ListFindings(ctx, store.ListFindingsParams{
		EngagementID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID, Limit: MaxFindings,
	})
	if err != nil {
		return nil, fmt.Errorf("listing findings: %w", err)
	}
	out := make([]Summary, 0, len(rows))
	for _, r := range rows {
		score, err := storedScore(r.CvssVector, r.CvssTenths)
		if err != nil {
			return nil, err
		}
		out = append(out, Summary{
			ID: r.ID, Title: r.Title, Severity: Severity(r.Severity), Source: Source(r.SeveritySource), CVSS: score, CWE: StoredCWE(r.Cwe),
			AssetCount: int(r.AssetCount), TranslationNeeded: r.TranslationNeeded,
			Status: Status(r.Status), Approved: r.Approved, RemediationStatus: r.RemediationStatus, CommentCount: int(r.CommentCount),
			Version: r.Version, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
		})
	}
	slices.SortStableFunc(out, func(a, b Summary) int {
		if d := rank(b.Severity) - rank(a.Severity); d != 0 {
			return d
		}
		return tenthsOf(b.CVSS) - tenthsOf(a.CVSS)
	})
	return out, nil
}

// tenthsOf orders findings without a score below those scored 0.0.
func tenthsOf(s *cvss.Score) int {
	if s == nil {
		return -1
	}
	return s.Tenths
}

// storedScore rebuilds the score of a stored vector. The vector is parsed
// again for its version, kind and base score, but the score and rating are
// the ones stored when the finding was saved: a change in the scoring code
// does not silently change a finding.
func storedScore(vector string, tenths sql.NullInt16) (*cvss.Score, error) {
	if vector == "" {
		return nil, nil //nolint:nilnil // no vector is not an error
	}
	s, err := cvss.Parse(vector)
	if err != nil {
		return nil, fmt.Errorf("stored CVSS vector does not parse: %w", err)
	}
	if !tenths.Valid {
		return nil, errors.New("stored CVSS vector without a score")
	}
	s.Tenths = int(tenths.Int16)
	s.Rating = cvss.RatingOf(s.Tenths)
	if s.Version == cvss.V40 {
		s.BaseTenths = s.Tenths
	}
	return &s, nil
}

// cvssColumns returns the stored form of a scored vector.
func cvssColumns(s *cvss.Score) (string, sql.NullInt16) {
	if s == nil {
		return "", sql.NullInt16{}
	}
	return s.Vector, sql.NullInt16{Int16: int16(s.Tenths), Valid: true} //nolint:gosec // G115: 0..100.
}

// Get returns a finding of an engagement within the scope.
func (s *Service) Get(ctx context.Context, sc policy.InternalScope, eid, fid id.ID) (Finding, error) {
	return get(ctx, s.q, sc, eid, fid)
}

func get(ctx context.Context, q *store.Queries, sc policy.InternalScope, eid, fid id.ID) (Finding, error) {
	r, err := q.GetFinding(ctx, store.GetFindingParams{ID: fid, EngagementID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID})
	if errors.Is(err, sql.ErrNoRows) {
		return Finding{}, ErrNotFound
	}
	if err != nil {
		return Finding{}, fmt.Errorf("reading finding: %w", err)
	}
	score, err := storedScore(r.CvssVector, r.CvssTenths)
	if err != nil {
		return Finding{}, err
	}
	f := Finding{
		Summary: Summary{
			ID: r.ID, Title: r.Title, Severity: Severity(r.Severity), Source: Source(r.SeveritySource), CVSS: score, CWE: StoredCWE(r.Cwe),
			TranslationNeeded: r.TranslationNeeded, Status: Status(r.Status), Approved: r.Approved, RemediationStatus: r.RemediationStatus,
			Version: r.Version, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
		},
		SeverityReason: r.SeverityReason,
		Description:    r.Description, Impact: r.Impact, Recommendation: r.Recommendation, References: r.Refs,
		CreatedBy: Ref{ID: r.CreatedBy, Name: r.CreatorName}, UpdatedBy: Ref{ID: r.UpdatedBy, Name: r.UpdaterName},
		Submitted: stampOf(r.SubmittedBy, r.SubmitterName, r.SubmittedAt),
		Finalized: stampOf(r.FinalizedBy, r.FinalizerName, r.FinalizedAt),
		ImportKey: r.ImportKey,
	}
	if f.Vulnatrix, err = StoredOrigin(r.VulnatrixID, r.VulnatrixVersion, r.VulnatrixNote); err != nil {
		return Finding{}, err
	}
	editors, err := q.ListFindingEditors(ctx, store.ListFindingEditorsParams{
		FindingID: fid, EngagementID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID,
	})
	if err != nil {
		return Finding{}, fmt.Errorf("listing editors: %w", err)
	}
	f.Editors = make([]Ref, 0, len(editors))
	for _, e := range editors {
		f.Editors = append(f.Editors, Ref{ID: e.UserID, Name: e.DisplayName})
	}
	comments, err := q.CountFindingComments(ctx, store.CountFindingCommentsParams{FindingID: fid, EngagementID: eid})
	if err != nil {
		return Finding{}, fmt.Errorf("counting comments: %w", err)
	}
	f.CommentCount = int(comments)
	if r.TemplateLocale != "" {
		f.Template = &TemplateCopy{Version: uint32(r.TemplateVersion.Int32), Locale: r.TemplateLocale} //nolint:gosec // G115: a stored INT UNSIGNED.
		if r.TemplateID.Valid {
			tid := r.TemplateID.ID
			f.Template.ID = &tid
		}
	}
	// Trees of an older format are made again; nothing is written on a read.
	if r.DocsVersion != markdown.Version || json.Unmarshal(r.Docs, &f.Docs) != nil {
		if f.Docs, err = render(ctx, sc.UserID, f.Description, f.Impact, f.Recommendation, f.References); err != nil {
			return Finding{}, err
		}
	}
	stored, err := q.ListFindingAssets(ctx, store.ListFindingAssetsParams{FindingID: fid, EngagementID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID})
	if err != nil {
		return Finding{}, fmt.Errorf("listing assets: %w", err)
	}
	items, err := scopeEntries(ctx, q, sc, eid)
	if err != nil {
		return Finding{}, err
	}
	f.AssetCount = len(stored)
	f.Assets = make([]Asset, 0, len(stored))
	for _, a := range stored {
		t, err := scope.Parse(scope.Type(a.Kind), a.Target, a.Ports)
		if err != nil {
			return Finding{}, fmt.Errorf("stored asset does not parse: %w", err)
		}
		cov := scope.Coverage(t, items)
		f.Assets = append(f.Assets, Asset{
			Type: t.Type, Value: t.Value, Ports: t.Ports.String(), Coverage: cov,
			Acknowledged: cov != scope.CoverageIn && slices.Contains(splitCodes(a.Acknowledged), warningCode(cov)),
		})
	}
	return f, nil
}

// Create adds a finding to an engagement within the scope.
func (s *Service) Create(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid id.ID, in Input) (Finding, error) {
	v, err := normalize(ctx, sc.UserID, in)
	if err != nil {
		return Finding{}, err
	}
	// A new finding has no evidence yet: every reference is unknown.
	if err := v.checkRefs(nil); err != nil {
		return Finding{}, err
	}
	// Only a copy of a library template can need a translation.
	if v.translationNeeded != nil && *v.translationNeeded {
		return Finding{}, fieldErr("translation_needed", ReasonNotApplicable)
	}
	weakness, err := SettleCWE(v.cwe, sql.NullInt32{})
	if err != nil {
		return Finding{}, err
	}
	fid, err := id.New()
	if err != nil {
		return Finding{}, err
	}
	var out Finding
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if err := lockEngagement(ctx, q, sc, eid); err != nil {
			return err
		}
		if n, err := q.CountFindings(ctx, eid); err != nil {
			return fmt.Errorf("counting findings: %w", err)
		} else if n >= MaxFindings {
			return ErrTooMany
		}
		ack, codes, err := checkScope(ctx, q, sc, eid, v, nil)
		if err != nil {
			return err
		}
		vector, tenths := cvssColumns(v.cvss)
		if err := q.CreateFinding(ctx, store.CreateFindingParams{
			ID: fid, EngagementID: eid, Title: v.title, Severity: string(v.severity),
			CvssVector: vector, CvssTenths: tenths, SeveritySource: string(v.source), SeverityReason: v.severityReason,
			Cwe: weakness, Description: v.description, Impact: v.impact, Recommendation: v.recommendation, Refs: v.references,
			Docs: v.docs, DocsVersion: markdown.Version, CreatedBy: a.UserID, UpdatedBy: a.UserID,
		}); err != nil {
			return fmt.Errorf("creating finding: %w", err)
		}
		if err := writeAssets(ctx, q, eid, fid, v.assets, ack); err != nil {
			return err
		}
		if err := AddEditor(ctx, q, eid, fid, a.UserID); err != nil {
			return err
		}
		details, err := s.recordAcknowledgement(ctx, q, a, eid, fid, lifecycle.KindFindingScope, codes, v.reason)
		if err != nil {
			return err
		}
		details["finding_id"], details["severity"], details["assets"] = fid.String(), string(v.severity), strconv.Itoa(len(v.assets))
		details["severity_source"] = string(v.source)
		record(a.Event(audit.ActionFindingCreate, audit.OutcomeSuccess, eid, details))
		out, err = get(ctx, q, sc, eid, fid)
		return err
	})
	return out, err
}

// Update replaces a finding last read at version, including its assets.
func (s *Service) Update(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, fid id.ID, version uint32, in Input) (Finding, error) {
	v, err := normalize(ctx, sc.UserID, in)
	if err != nil {
		return Finding{}, err
	}
	var out Finding
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if err := lockEngagement(ctx, q, sc, eid); err != nil {
			return err
		}
		before, err := lockFinding(ctx, q, eid, fid, version)
		if err != nil {
			return err
		}
		if Status(before.Status) != StatusDraft {
			return ErrLocked
		}
		translationNeeded := before.TranslationNeeded
		if v.translationNeeded != nil {
			if *v.translationNeeded && before.TemplateLocale == "" {
				return fieldErr("translation_needed", ReasonNotApplicable)
			}
			translationNeeded = *v.translationNeeded
		}
		weakness, err := SettleCWE(v.cwe, before.Cwe)
		if err != nil {
			return err
		}
		// Evidence is deleted under the engagement lock too, so the
		// references stay valid until the commit.
		have, err := q.ListEvidenceNumbers(ctx, store.ListEvidenceNumbersParams{FindingID: fid, EngagementID: eid})
		if err != nil {
			return fmt.Errorf("listing evidence: %w", err)
		}
		if err := v.checkRefs(have); err != nil {
			return err
		}
		stored, err := q.ListFindingAssets(ctx, store.ListFindingAssetsParams{FindingID: fid, EngagementID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID})
		if err != nil {
			return fmt.Errorf("listing assets: %w", err)
		}
		ack, codes, err := checkScope(ctx, q, sc, eid, v, stored)
		if err != nil {
			return err
		}
		vector, tenths := cvssColumns(v.cvss)
		if err := q.UpdateFinding(ctx, store.UpdateFindingParams{
			Title: v.title, Severity: string(v.severity),
			CvssVector: vector, CvssTenths: tenths, SeveritySource: string(v.source), SeverityReason: v.severityReason,
			Cwe: weakness, TranslationNeeded: translationNeeded, Description: v.description, Impact: v.impact,
			Recommendation: v.recommendation, Refs: v.references, Docs: v.docs, DocsVersion: markdown.Version,
			UpdatedBy: a.UserID, ID: fid, EngagementID: eid,
		}); err != nil {
			return fmt.Errorf("updating finding: %w", err)
		}
		if err := q.DeleteFindingAssets(ctx, store.DeleteFindingAssetsParams{FindingID: fid, EngagementID: eid}); err != nil {
			return fmt.Errorf("replacing assets: %w", err)
		}
		if err := writeAssets(ctx, q, eid, fid, v.assets, ack); err != nil {
			return err
		}
		fields := changed(before, v, weakness, translationNeeded, stored)
		// Saving without a change, or only marking the text translated, does
		// not make the user an author of the content.
		if len(fields) > 0 && !slices.Equal(fields, []string{"translation_needed"}) {
			if err := AddEditor(ctx, q, eid, fid, a.UserID); err != nil {
				return err
			}
		}
		details, err := s.recordAcknowledgement(ctx, q, a, eid, fid, lifecycle.KindFindingScope, codes, v.reason)
		if err != nil {
			return err
		}
		details["finding_id"], details["severity"], details["assets"] = fid.String(), string(v.severity), strconv.Itoa(len(v.assets))
		details["severity_source"] = string(v.source)
		details["changed"] = strings.Join(fields, ",")
		record(a.Event(audit.ActionFindingUpdate, audit.OutcomeSuccess, eid, details))
		out, err = get(ctx, q, sc, eid, fid)
		return err
	})
	return out, err
}

// Delete removes a finding last read at version, with its assets and its
// evidence; the evidence files' blobs are removed after the commit.
func (s *Service) Delete(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, fid id.ID, version uint32) error {
	var files []id.ID
	err := s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if err := lockEngagement(ctx, q, sc, eid); err != nil {
			return err
		}
		before, err := lockFinding(ctx, q, eid, fid, version)
		if err != nil {
			return err
		}
		if Status(before.Status) != StatusDraft {
			return ErrLocked
		}
		published, err := q.CountFindingPublications(ctx, store.CountFindingPublicationsParams{FindingID: fid, EngagementID: eid})
		if err != nil {
			return fmt.Errorf("counting publications: %w", err)
		}
		if published > 0 {
			return ErrPublished
		}
		n, err := q.CountFindingAssets(ctx, store.CountFindingAssetsParams{FindingID: fid, EngagementID: eid})
		if err != nil {
			return fmt.Errorf("counting assets: %w", err)
		}
		ev, err := q.CountEvidence(ctx, store.CountEvidenceParams{FindingID: fid, EngagementID: eid})
		if err != nil {
			return fmt.Errorf("counting evidence: %w", err)
		}
		if files, err = q.ListFindingAttachmentIDs(ctx, store.ListFindingAttachmentIDsParams{EngagementID: eid, FindingID: fid}); err != nil {
			return fmt.Errorf("listing evidence files: %w", err)
		}
		// Evidence and its files go with the finding (ON DELETE CASCADE).
		if err := q.DeleteFinding(ctx, store.DeleteFindingParams{ID: fid, EngagementID: eid}); err != nil {
			return fmt.Errorf("deleting finding: %w", err)
		}
		record(a.Event(audit.ActionFindingDelete, audit.OutcomeSuccess, eid, map[string]string{
			"finding_id": fid.String(), "severity": before.Severity, "assets": strconv.FormatInt(n, 10),
			"evidence": strconv.FormatInt(ev.N, 10), "files_deleted": strconv.Itoa(len(files)),
		}))
		return nil
	})
	if err == nil && s.blobs != nil && len(files) > 0 {
		s.blobs.RemoveBlobs(ctx, files, "finding deleted")
	}
	return err
}

// checkScope checks the assets against the scope. Warnings that are new,
// i.e. not already acknowledged for an unchanged asset, must be
// acknowledged exactly and with a reason. It returns the code to store per
// asset and the new codes, deduplicated and sorted, for the timeline.
func checkScope(ctx context.Context, q *store.Queries, sc policy.InternalScope, eid id.ID,
	v normalized, stored []store.ListFindingAssetsRow,
) (ack, codes []string, err error) {
	items, err := scopeEntries(ctx, q, sc, eid)
	if err != nil {
		return nil, nil, err
	}
	known := make(map[string][]string, len(stored))
	for _, st := range stored {
		known[string(st.TargetKey)] = splitCodes(st.Acknowledged)
	}
	ack = make([]string, len(v.assets))
	var raised []string
	for i, t := range v.assets {
		cov := scope.Coverage(t, items)
		if cov == scope.CoverageIn {
			continue
		}
		code := warningCode(cov)
		ack[i] = code
		if slices.Contains(known[string(t.Key())], code) {
			continue // acknowledged before, unchanged since
		}
		raised = append(raised, code+"@"+strconv.Itoa(i))
		codes = append(codes, code)
	}
	slices.Sort(raised)
	if !lifecycle.Acknowledges(v.acknowledge, raised) {
		if raised == nil {
			raised = []string{}
		}
		return nil, nil, &WarningsError{Warnings: raised}
	}
	if len(raised) == 0 {
		return ack, nil, nil
	}
	if v.reason == "" {
		return nil, nil, fieldErr("reason", ReasonRequired)
	}
	slices.Sort(codes)
	return ack, slices.Compact(codes), nil
}

// recordAcknowledgement puts acknowledged warnings of a written finding on
// the timeline as an event of kind and returns the audit details: the codes,
// the timeline event and a MAC of the reason, never the reason.
// A reopening is recorded with its reason even without codes.
func (s *Service) recordAcknowledgement(ctx context.Context, q *store.Queries, a audit.Actor, eid, fid id.ID,
	kind string, codes []string, reason string,
) (map[string]string, error) {
	details := map[string]string{}
	if len(codes) == 0 && kind != lifecycle.KindFindingReopen {
		return details, nil
	}
	tid, err := id.New()
	if err != nil {
		return nil, err
	}
	warnings := strings.Join(codes, ",")
	if err := q.CreateTimelineEvent(ctx, store.CreateTimelineEventParams{
		ID: tid, EngagementID: eid, Kind: kind, FindingID: id.NullID{ID: fid, Valid: true},
		Warnings: warnings, Reason: reason, ActorID: a.UserID, CreatedAt: s.now().UTC(),
	}); err != nil {
		return nil, fmt.Errorf("recording timeline event: %w", err)
	}
	if warnings != "" {
		details["warnings"] = warnings
	}
	details["timeline_event_id"] = tid.String()
	if s.keys != nil {
		details["reason_key_id"], details["reason_mac"] = s.keys.DetailMAC(lifecycle.ReasonMACPurpose, []byte(reason))
	}
	return details, nil
}

func warningCode(coverage string) string {
	if coverage == scope.CoverageOut {
		return WarnAssetOutOfScope
	}
	return WarnAssetNotInScope
}

func splitCodes(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

func writeAssets(ctx context.Context, q *store.Queries, eid, fid id.ID, assets []scope.Target, ack []string) error {
	for i, t := range assets {
		aid, err := id.New()
		if err != nil {
			return err
		}
		if err := q.CreateFindingAsset(ctx, store.CreateFindingAssetParams{
			ID: aid, EngagementID: eid, FindingID: fid, Position: uint16(i),
			Kind: string(t.Type), Target: t.Value, Ports: t.Ports.String(), TargetKey: t.Key(), Acknowledged: ack[i],
		}); err != nil {
			return fmt.Errorf("creating asset: %w", err)
		}
	}
	return nil
}

// scopeEntries reads the engagement's scope for the coverage check.
func scopeEntries(ctx context.Context, q *store.Queries, sc policy.InternalScope, eid id.ID) ([]scope.Entry, error) {
	rows, err := q.ListScopeTargets(ctx, store.ListScopeTargetsParams{EngagementID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID})
	if err != nil {
		return nil, fmt.Errorf("reading scope: %w", err)
	}
	out := make([]scope.Entry, 0, len(rows))
	for _, r := range rows {
		t, err := scope.Parse(scope.Type(r.Kind), r.Target, r.Ports)
		if err != nil {
			return nil, fmt.Errorf("stored scope item does not parse: %w", err)
		}
		out = append(out, scope.Entry{Target: t, InScope: r.InScope})
	}
	return out, nil
}

// changed names the fields an update changes, never their values.
func changed(before store.LockFindingRow, v normalized, weakness sql.NullInt32, translationNeeded bool, stored []store.ListFindingAssetsRow) []string {
	var out []string
	if before.TranslationNeeded != translationNeeded {
		out = append(out, "translation_needed")
	}
	if before.Cwe != weakness {
		out = append(out, "cwe")
	}
	vector, _ := cvssColumns(v.cvss)
	for _, f := range []struct {
		name       string
		old, value string
	}{
		{"title", before.Title, v.title},
		{"severity", before.Severity, string(v.severity)},
		{"cvss", before.CvssVector, vector},
		{"severity_source", before.SeveritySource, string(v.source)},
		{"severity_reason", before.SeverityReason, v.severityReason},
		{"description", before.Description, v.description},
		{"impact", before.Impact, v.impact},
		{"recommendation", before.Recommendation, v.recommendation},
		{"references", before.Refs, v.references},
	} {
		if f.old != f.value {
			out = append(out, f.name)
		}
	}
	keys := make([]string, 0, len(stored))
	for _, st := range stored {
		keys = append(keys, string(st.TargetKey))
	}
	now := make([]string, 0, len(v.assets))
	for _, t := range v.assets {
		now = append(now, string(t.Key()))
	}
	if !slices.Equal(keys, now) {
		out = append(out, "assets")
	}
	return out
}

func checkEngagement(ctx context.Context, q *store.Queries, sc policy.InternalScope, eid id.ID) error {
	_, err := q.CheckEngagement(ctx, store.CheckEngagementParams{ID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID})
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("reading engagement: %w", err)
	}
	return nil
}

func lockEngagement(ctx context.Context, q *store.Queries, sc policy.InternalScope, eid id.ID) error {
	_, err := lockEngagementRow(ctx, q, sc, eid)
	return err
}

func lockEngagementRow(ctx context.Context, q *store.Queries, sc policy.InternalScope, eid id.ID) (store.LockEngagementRow, error) {
	r, err := q.LockEngagement(ctx, store.LockEngagementParams{ID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID})
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrNotFound
	}
	if err != nil {
		return r, fmt.Errorf("locking engagement: %w", err)
	}
	if lifecycle.Frozen(lifecycle.State(r.State)) {
		return r, lifecycle.ErrFrozen // closed or cancelled: read-only
	}
	return r, nil
}

func lockFinding(ctx context.Context, q *store.Queries, eid, fid id.ID, version uint32) (store.LockFindingRow, error) {
	r, err := q.LockFinding(ctx, store.LockFindingParams{ID: fid, EngagementID: eid})
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrNotFound
	}
	if err != nil {
		return r, fmt.Errorf("locking finding: %w", err)
	}
	if r.Version != version {
		return r, ErrVersionMismatch
	}
	return r, nil
}

// inTx runs a change and its audit events in one transaction.
func (s *Service) inTx(ctx context.Context, fn func(q *store.Queries, record func(audit.Event)) error) error {
	return s.audit.Atomic(ctx, func(tx *sql.Tx, record func(audit.Event)) error {
		return fn(s.q.WithTx(tx), record)
	})
}
