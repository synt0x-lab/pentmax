package findings

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/cvss"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/markdown"
	"github.com/synt0x-lab/pentmax/internal/policy"
)

// FallbackLocale is the translation copied when a template has none in the
// engagement's report locale; a template without it falls back
// to its source locale.
const FallbackLocale = "en"

// SeverityInput is the severity part of a finding or a library template.
type SeverityInput struct {
	Severity, CVSS, Reason string
}

// SettledSeverity is a validated severity: its value, where it comes from,
// the scored vector (nil without one) and the override reason.
type SettledSeverity struct {
	Severity Severity
	Source   Source
	CVSS     *cvss.Score
	Reason   string
}

// SettleSeverity applies the severity rules of findings to the
// severity of a library template, so templates and findings cannot drift
// apart. Field errors name "severity", "cvss" and "severity_reason".
func SettleSeverity(in SeverityInput) (SettledSeverity, error) {
	var v normalized
	if err := v.setSeverity(Input{Severity: in.Severity, CVSS: in.CVSS, SeverityReason: in.Reason}); err != nil {
		return SettledSeverity{}, err
	}
	return SettledSeverity{Severity: v.severity, Source: v.source, CVSS: v.cvss, Reason: v.severityReason}, nil
}

// CVSSColumns returns the stored form of a scored vector: the vector and
// its score in tenths, NULL without one.
func CVSSColumns(s *cvss.Score) (string, sql.NullInt16) { return cvssColumns(s) }

// RenderDocs parses stored Markdown again on behalf of user: for trees of
// an older format.
func RenderDocs(ctx context.Context, user id.ID, t TextInput) (Docs, error) {
	return render(ctx, user, t.Description, t.Impact, t.Recommendation, t.References)
}

// StoredScore rebuilds the score of a stored vector without scoring it
// again.
func StoredScore(vector string, tenths sql.NullInt16) (*cvss.Score, error) {
	return storedScore(vector, tenths)
}

// CreateFromTemplate adds a finding to an engagement as a copy of a library
// template with its severity, CWE and origin: the translation in the engagement's report locale,
// or the en translation flagged as needing translation. The copy records
// the template, its version and the copied locale; later changes of the
// template do not reach it. The finding has no affected assets, so there
// is nothing to check against the scope.
func (s *Service) CreateFromTemplate(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, tid id.ID) (Finding, error) {
	fid, err := id.New()
	if err != nil {
		return Finding{}, err
	}
	var out Finding
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		eng, err := lockEngagementRow(ctx, q, sc, eid)
		if err != nil {
			return err
		}
		if n, err := q.CountFindings(ctx, eid); err != nil {
			return fmt.Errorf("counting findings: %w", err)
		} else if n >= MaxFindings {
			return ErrTooMany
		}
		// The template is read-locked until the commit: a concurrent change
		// of it or of a translation waits, so the copy is the recorded version.
		tpl, err := q.ShareTemplate(ctx, tid)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrTemplateNotFound
		}
		if err != nil {
			return fmt.Errorf("reading template: %w", err)
		}
		src, err := copySource(ctx, q, tid, eng.ReportLocale, tpl.SourceLocale)
		if err != nil {
			return err
		}
		sev, err := templateSeverity(tpl)
		if err != nil {
			return err
		}
		docs := src.Docs
		if src.DocsVersion != markdown.Version || !json.Valid(docs) {
			// Trees of an older format are made again.
			d, err := render(ctx, sc.UserID, src.Description, src.Impact, src.Recommendation, src.Refs)
			if err != nil {
				return err
			}
			if docs, err = json.Marshal(d); err != nil {
				return err
			}
		}
		needed := src.Locale != eng.ReportLocale
		vector, tenths := cvssColumns(sev.CVSS)
		if err := q.CreateFinding(ctx, store.CreateFindingParams{
			ID: fid, EngagementID: eid, Title: src.Title, Severity: string(sev.Severity),
			CvssVector: vector, CvssTenths: tenths, SeveritySource: string(sev.Source), SeverityReason: sev.Reason, Cwe: tpl.Cwe,
			TemplateID:        id.NullID{ID: tid, Valid: true},
			TemplateVersion:   sql.NullInt32{Int32: int32(tpl.Version), Valid: true}, //nolint:gosec // G115: a stored INT UNSIGNED far below 2^31.
			TemplateLocale:    src.Locale,
			TranslationNeeded: needed,
			VulnatrixID:       tpl.VulnatrixID.String, VulnatrixVersion: tpl.VulnatrixVersion, VulnatrixNote: tpl.VulnatrixNote,
			Description: src.Description, Impact: src.Impact, Recommendation: src.Recommendation, Refs: src.Refs,
			Docs: docs, DocsVersion: markdown.Version, CreatedBy: a.UserID, UpdatedBy: a.UserID,
		}); err != nil {
			return fmt.Errorf("creating finding: %w", err)
		}
		if err := AddEditor(ctx, q, eid, fid, a.UserID); err != nil {
			return err
		}
		record(a.Event(audit.ActionFindingCreate, audit.OutcomeSuccess, eid, map[string]string{
			"finding_id": fid.String(), "severity": string(sev.Severity), "severity_source": string(sev.Source), "assets": "0",
			"template_id": tid.String(), "template_version": strconv.FormatUint(uint64(tpl.Version), 10),
			"locale": src.Locale, "translation_needed": strconv.FormatBool(needed),
		}))
		out, err = get(ctx, q, sc, eid, fid)
		return err
	})
	return out, err
}

// copySource picks the translation to copy: the locale's, else en, else
// the template's source locale, which every template has.
func copySource(ctx context.Context, q *store.Queries, tid id.ID, locale, source string) (store.ListTemplateCopySourcesRow, error) {
	rows, err := q.ListTemplateCopySources(ctx, store.ListTemplateCopySourcesParams{TemplateID: tid, Locale: locale, SourceLocale: source})
	if err != nil {
		return store.ListTemplateCopySourcesRow{}, fmt.Errorf("reading template translation: %w", err)
	}
	for _, want := range []string{locale, FallbackLocale, source} {
		for _, r := range rows {
			if r.Locale == want {
				return r, nil
			}
		}
	}
	return store.ListTemplateCopySourcesRow{}, errors.New("finding template without its source translation")
}

// templateSeverity scores the template's vector again for the new finding
// (a finding stores the score of the time it was saved) and keeps
// a manual severity with its reason. A template whose severity no longer
// follows the rules (scoring changed since it was saved) is copied with the
// derived severity rather than refused.
func templateSeverity(tpl store.ShareTemplateRow) (SettledSeverity, error) {
	in := SeverityInput{CVSS: tpl.CvssVector}
	if Source(tpl.SeveritySource) == SourceManual {
		in.Severity, in.Reason = tpl.Severity, tpl.SeverityReason
	}
	sev, err := SettleSeverity(in)
	if err == nil {
		return sev, nil
	}
	var fe *FieldError
	if errors.As(err, &fe) && fe.Field == "severity_reason" {
		// The override now equals the score (or the reverse): derive it.
		return SettleSeverity(SeverityInput{CVSS: tpl.CvssVector, Severity: tpl.Severity})
	}
	return SettledSeverity{}, fmt.Errorf("stored template severity: %w", err)
}
