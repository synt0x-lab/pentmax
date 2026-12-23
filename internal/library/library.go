// Package library manages the finding library: reusable
// finding templates with one translation per report locale.
//
// Invariants enforced here, not in the callers:
//   - The library is organization-wide: it is not bound to an engagement
//     and takes no query scope. The route policies decide who may delete a
//     template (admins); every internal user may read and extend it.
//   - A template has a source locale, the language it was first written
//     in. Its translation cannot be deleted, so every template has text.
//   - New translations use the configured report locales (reports.locales). A translation in a locale removed from the configuration
//     can still be edited and deleted.
//   - Severity, CWE and text follow the rules of findings (findings.NormalizeText); a template has no evidence, so Markdown that
//     references evidence is refused.
//   - Every change of a template or of a translation increments the
//     template's version; an unchanged save keeps it. Findings
//     record the version they copied, and are never changed by the library.
//   - Only an import (ImportVulnatrix) writes where a template comes from and
//     its internal note. Both stay inside: they reach findings created from
//     the template, never a report or the portal.
//   - Every change is audited in its transaction, with IDs,
//     locale codes and changed field names, never the text.
package library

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
	"github.com/synt0x-lab/pentmax/internal/findings"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/markdown"
	"github.com/synt0x-lab/pentmax/internal/policy"
)

// Limits (the API spec states the same).
const (
	// MaxTemplates bounds the library until its list needs paging.
	MaxTemplates = 2000
	// MaxTranslations bounds the translations of one template; it equals
	// the largest number of configured report locales.
	MaxTranslations = 20
)

var (
	// ErrNotFound means there is no such template (or translation).
	ErrNotFound = errors.New("finding template not found")
	// ErrVersionMismatch means the template changed since the caller read it.
	ErrVersionMismatch = errors.New("the finding template was changed in the meantime")
	// ErrTooMany means the library has MaxTemplates templates.
	ErrTooMany = errors.New("the finding library is full")
	// ErrTooManyTranslations means the template has MaxTranslations
	// translations.
	ErrTooManyTranslations = errors.New("the finding template has too many translations")
	// ErrSourceTranslation means a deletion of the source locale's
	// translation, which every template keeps.
	ErrSourceTranslation = errors.New("the source translation of a template cannot be deleted")
	// ErrEvidenceReferences means a finding saved as a template references
	// its evidence in Markdown; a template has no evidence.
	ErrEvidenceReferences = errors.New("the finding references evidence")
	// ErrLocaleNotEnabled means a finding saved as a template is written in
	// a report locale that is no longer configured.
	ErrLocaleNotEnabled = errors.New("the engagement's report locale is not enabled")
)

// ReasonUnknownLocale is the field error reason of a locale that is not a
// configured report locale.
const ReasonUnknownLocale = "unknown_locale"

// FieldError rejects an input field; the reasons are those of findings
// plus ReasonUnknownLocale.
type FieldError = findings.FieldError

// Ref names a user.
type Ref = findings.Ref

// Summary is a template in the list.
type Summary struct {
	ID id.ID
	// Title is the en title, or the source locale's without an en
	// translation.
	Title        string
	SourceLocale string
	// Locales are the locales of the translations, ascending.
	Locales  []string
	Severity findings.Severity
	Source   findings.Source
	// CVSS is the scored vector, nil without one; its score is the stored
	// one.
	CVSS *cvss.Score
	// CWE is the weakness the template describes, nil without one.
	CWE *cwe.Entry
	// VulnatrixID is the finding the template was imported from, empty for
	// one that was not; Retired: a later release withdrew that finding.
	VulnatrixID string
	Retired     bool
	Version     uint32
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// Translation is the text of a template in one locale.
type Translation struct {
	Locale                                                 string
	Title, Description, Impact, Recommendation, References string
	Docs                                                   findings.Docs
	// SourceChanged: an import changed the en text after this was written.
	SourceChanged bool
	UpdatedBy     Ref
	UpdatedAt     time.Time
}

// Template is a template with all its translations.
type Template struct {
	Summary
	// SeverityReason justifies an override, empty otherwise.
	SeverityReason string
	// Translations are ordered by locale.
	Translations         []Translation
	CreatedBy, UpdatedBy Ref
	// Vulnatrix is set for a template imported from Vulnatrix.
	Vulnatrix *VulnatrixOrigin
}

// Classification is the language-neutral part of a template, the input of
// Update.
type Classification struct {
	Severity findings.SeverityInput
	// CWE follows findings.SettleCWE: 0 is none, nil keeps the stored one.
	CWE *int
}

// NewTemplate is the input of Create: the severity, the CWE and the text in
// the source locale.
type NewTemplate struct {
	Classification
	// Locale is the source locale; empty is findings.FallbackLocale.
	Locale string
	Text   findings.TextInput
}

// Service manages the finding library.
type Service struct {
	q       *store.Queries
	audit   audit.Auditor
	locales []string
}

// Options are the dependencies of a Service.
type Options struct {
	DB    *sql.DB
	Audit audit.Auditor
	// Locales are the configured report locales (reports.locales); nil
	// allows findings.FallbackLocale only.
	Locales []string
}

// New returns a library service.
func New(o Options) *Service {
	locales := o.Locales
	if len(locales) == 0 {
		locales = []string{findings.FallbackLocale}
	}
	return &Service{q: store.New(o.DB), audit: o.Audit, locales: slices.Clone(locales)}
}

// Locales returns the configured report locales in their configured order.
func (s *Service) Locales() []string { return slices.Clone(s.locales) }

// List returns the templates ordered by title (at most MaxTemplates).
func (s *Service) List(ctx context.Context) ([]Summary, error) {
	rows, err := s.q.ListTemplates(ctx, MaxTemplates)
	if err != nil {
		return nil, fmt.Errorf("listing templates: %w", err)
	}
	out := make([]Summary, 0, len(rows))
	for _, r := range rows {
		score, err := findings.StoredScore(r.CvssVector, r.CvssTenths)
		if err != nil {
			return nil, err
		}
		out = append(out, Summary{
			ID: r.ID, Title: r.Title, SourceLocale: r.SourceLocale, Locales: splitLocales(r.Locales.String),
			Severity: findings.Severity(r.Severity), Source: findings.Source(r.SeveritySource), CVSS: score, CWE: findings.StoredCWE(r.Cwe),
			VulnatrixID: r.VulnatrixID.String, Retired: r.Retired,
			Version: r.Version, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
		})
	}
	return out, nil
}

// Get returns a template with its translations. viewer parses trees of an
// older format again, if any (one parse per user, markdown.ParseFor).
func (s *Service) Get(ctx context.Context, viewer, tid id.ID) (Template, error) {
	return get(ctx, s.q, viewer, tid)
}

func get(ctx context.Context, q *store.Queries, viewer, tid id.ID) (Template, error) {
	r, err := q.GetTemplate(ctx, tid)
	if errors.Is(err, sql.ErrNoRows) {
		return Template{}, ErrNotFound
	}
	if err != nil {
		return Template{}, fmt.Errorf("reading template: %w", err)
	}
	score, err := findings.StoredScore(r.CvssVector, r.CvssTenths)
	if err != nil {
		return Template{}, err
	}
	trs, err := q.ListTemplateTranslations(ctx, tid)
	if err != nil {
		return Template{}, fmt.Errorf("reading translations: %w", err)
	}
	t := Template{
		Summary: Summary{
			ID: r.ID, SourceLocale: r.SourceLocale, Severity: findings.Severity(r.Severity),
			Source: findings.Source(r.SeveritySource), CVSS: score, CWE: findings.StoredCWE(r.Cwe),
			VulnatrixID: r.VulnatrixID.String, Retired: r.RetiredSince != "",
			Version: r.Version, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
		},
		SeverityReason: r.SeverityReason,
		Translations:   make([]Translation, 0, len(trs)),
		CreatedBy:      Ref{ID: r.CreatedBy, Name: r.CreatorName}, UpdatedBy: Ref{ID: r.UpdatedBy, Name: r.UpdaterName},
	}
	for _, tr := range trs {
		out := Translation{
			Locale: tr.Locale, Title: tr.Title, Description: tr.Description, Impact: tr.Impact,
			Recommendation: tr.Recommendation, References: tr.Refs,
			SourceChanged: tr.SourceChanged,
			UpdatedBy:     Ref{ID: tr.UpdatedBy, Name: tr.UpdaterName}, UpdatedAt: tr.UpdatedAt,
		}
		// Trees of an older format are made again; nothing is written on a read.
		if tr.DocsVersion != markdown.Version || json.Unmarshal(tr.Docs, &out.Docs) != nil {
			if out.Docs, err = findings.RenderDocs(ctx, viewer, findings.TextInput{
				Description: tr.Description, Impact: tr.Impact, Recommendation: tr.Recommendation, References: tr.Refs,
			}); err != nil {
				return Template{}, err
			}
		}
		t.Locales = append(t.Locales, tr.Locale)
		t.Translations = append(t.Translations, out)
	}
	t.Title = titleOf(t)
	if t.Vulnatrix, err = vulnatrixOrigin(r, t); err != nil {
		return Template{}, err
	}
	return t, nil
}

// titleOf is the title the list shows for t.
func titleOf(t Template) string {
	var source string
	for _, tr := range t.Translations {
		switch tr.Locale {
		case findings.FallbackLocale:
			return tr.Title
		case t.SourceLocale:
			source = tr.Title
		}
	}
	return source
}

// Create adds a template with its source translation.
func (s *Service) Create(ctx context.Context, a audit.Actor, in NewTemplate) (Template, error) {
	locale := in.Locale
	if locale == "" {
		locale = findings.FallbackLocale
	}
	if !slices.Contains(s.locales, locale) {
		return Template{}, &FieldError{Field: "locale", Reason: ReasonUnknownLocale}
	}
	sev, err := findings.SettleSeverity(in.Severity)
	if err != nil {
		return Template{}, err
	}
	weakness, err := findings.SettleCWE(in.CWE, sql.NullInt32{})
	if err != nil {
		return Template{}, err
	}
	text, err := findings.NormalizeText(ctx, a.UserID, in.Text)
	if err != nil {
		return Template{}, err
	}
	return s.create(ctx, a, locale, sev, weakness, text, map[string]string{"origin": "library"})
}

// CreateFromFinding saves a finding's text, severity and CWE as a new template.
// The finding is read through the caller's query scope; the
// copy is in the engagement's report locale and has no affected assets
// and no evidence. The finding's text may hold client data: the SPA warns
// before the call, and the audit event records the engagement and finding
// it came from.
func (s *Service) CreateFromFinding(ctx context.Context, sc policy.InternalScope, a audit.Actor, eid, fid id.ID) (Template, error) {
	eng, err := s.q.GetEngagement(ctx, store.GetEngagementParams{ID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID})
	if errors.Is(err, sql.ErrNoRows) {
		return Template{}, findings.ErrNotFound
	}
	if err != nil {
		return Template{}, fmt.Errorf("reading engagement: %w", err)
	}
	f, err := s.q.GetFinding(ctx, store.GetFindingParams{ID: fid, EngagementID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID})
	if errors.Is(err, sql.ErrNoRows) {
		return Template{}, findings.ErrNotFound
	}
	if err != nil {
		return Template{}, fmt.Errorf("reading finding: %w", err)
	}
	if !slices.Contains(s.locales, eng.ReportLocale) {
		return Template{}, ErrLocaleNotEnabled
	}
	in := findings.SeverityInput{CVSS: f.CvssVector}
	if findings.Source(f.SeveritySource) == findings.SourceManual {
		in.Severity, in.Reason = f.Severity, f.SeverityReason
	}
	sev, err := findings.SettleSeverity(in)
	if err != nil {
		var fe *FieldError
		if !errors.As(err, &fe) || fe.Field != "severity_reason" {
			return Template{}, fmt.Errorf("stored finding severity: %w", err)
		}
		// Scoring changed since the finding was saved: derive the severity.
		if sev, err = findings.SettleSeverity(findings.SeverityInput{CVSS: f.CvssVector, Severity: f.Severity}); err != nil {
			return Template{}, fmt.Errorf("stored finding severity: %w", err)
		}
	}
	text, err := findings.NormalizeText(ctx, a.UserID, findings.TextInput{
		Title: f.Title, Description: f.Description, Impact: f.Impact, Recommendation: f.Recommendation, References: f.Refs,
	})
	if err != nil {
		var fe *FieldError
		if errors.As(err, &fe) && fe.Reason == findings.ReasonUnknownEvidence {
			return Template{}, ErrEvidenceReferences
		}
		return Template{}, err
	}
	return s.create(ctx, a, eng.ReportLocale, sev, f.Cwe, text, map[string]string{
		"origin": "finding", "engagement_id": eid.String(), "finding_id": fid.String(),
		"finding_version": strconv.FormatUint(uint64(f.Version), 10),
	})
}

func (s *Service) create(ctx context.Context, a audit.Actor, locale string, sev findings.SettledSeverity, weakness sql.NullInt32,
	text findings.Text, details map[string]string,
) (Template, error) {
	tid, err := id.New()
	if err != nil {
		return Template{}, err
	}
	var out Template
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		// Concurrent creations may both pass the count: the cap is a bound
		// against unbounded growth, not an exact quota.
		if n, err := q.CountTemplates(ctx); err != nil {
			return fmt.Errorf("counting templates: %w", err)
		} else if n >= MaxTemplates {
			return ErrTooMany
		}
		vector, tenths := findings.CVSSColumns(sev.CVSS)
		if err := q.CreateTemplate(ctx, store.CreateTemplateParams{
			ID: tid, SourceLocale: locale, Severity: string(sev.Severity), CvssVector: vector, CvssTenths: tenths,
			SeveritySource: string(sev.Source), SeverityReason: sev.Reason, Cwe: weakness, CreatedBy: a.UserID, UpdatedBy: a.UserID,
		}); err != nil {
			return fmt.Errorf("creating template: %w", err)
		}
		if err := q.CreateTemplateTranslation(ctx, store.CreateTemplateTranslationParams{
			TemplateID: tid, Locale: locale, Title: text.Title, Description: text.Description, Impact: text.Impact,
			Recommendation: text.Recommendation, Refs: text.References, Docs: text.Docs, DocsVersion: markdown.Version,
			UpdatedBy: a.UserID,
		}); err != nil {
			return fmt.Errorf("creating translation: %w", err)
		}
		details["source_locale"], details["severity"], details["severity_source"] = locale, string(sev.Severity), string(sev.Source)
		record(a.Event(audit.ActionTemplateCreate, audit.OutcomeSuccess, tid, details))
		out, err = get(ctx, q, a.UserID, tid)
		return err
	})
	return out, err
}

// Update replaces the severity and the CWE of a template last read at version.
func (s *Service) Update(ctx context.Context, a audit.Actor, tid id.ID, version uint32, in Classification) (Template, error) {
	sev, err := findings.SettleSeverity(in.Severity)
	if err != nil {
		return Template{}, err
	}
	vector, tenths := findings.CVSSColumns(sev.CVSS)
	var out Template
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		before, err := lock(ctx, q, tid, version)
		if err != nil {
			return err
		}
		var changed []string
		for _, f := range []struct {
			name       string
			old, value string
		}{
			{"severity", before.Severity, string(sev.Severity)},
			{"cvss", before.CvssVector, vector},
			{"severity_source", before.SeveritySource, string(sev.Source)},
			{"severity_reason", before.SeverityReason, sev.Reason},
		} {
			if f.old != f.value {
				changed = append(changed, f.name)
			}
		}
		weakness, err := findings.SettleCWE(in.CWE, before.Cwe)
		if err != nil {
			return err
		}
		if weakness != before.Cwe {
			changed = append(changed, "cwe")
		}
		if len(changed) > 0 {
			if err := q.UpdateTemplate(ctx, store.UpdateTemplateParams{
				Severity: string(sev.Severity), CvssVector: vector, CvssTenths: tenths, SeveritySource: string(sev.Source),
				SeverityReason: sev.Reason, Cwe: weakness, UpdatedBy: a.UserID, ID: tid,
			}); err != nil {
				return fmt.Errorf("updating template: %w", err)
			}
			record(a.Event(audit.ActionTemplateUpdate, audit.OutcomeSuccess, tid, map[string]string{
				"changed": strings.Join(changed, ","), "severity": string(sev.Severity), "severity_source": string(sev.Source),
			}))
		}
		out, err = get(ctx, q, a.UserID, tid)
		return err
	})
	return out, err
}

// PutTranslation creates or replaces the translation of a template last
// read at version in locale.
func (s *Service) PutTranslation(ctx context.Context, a audit.Actor, tid id.ID, version uint32, locale string,
	in findings.TextInput,
) (Template, error) {
	text, err := findings.NormalizeText(ctx, a.UserID, in)
	if err != nil {
		return Template{}, err
	}
	var out Template
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if _, err := lock(ctx, q, tid, version); err != nil {
			return err
		}
		before, err := q.GetTemplateTranslation(ctx, store.GetTemplateTranslationParams{TemplateID: tid, Locale: locale})
		exists := err == nil
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("reading translation: %w", err)
		}
		details := map[string]string{"locale": locale, "created": strconv.FormatBool(!exists)}
		switch {
		case !exists:
			// A new translation needs a configured locale and room.
			if !slices.Contains(s.locales, locale) {
				return &FieldError{Field: "locale", Reason: ReasonUnknownLocale}
			}
			n, err := q.CountTemplateTranslations(ctx, tid)
			if err != nil {
				return fmt.Errorf("counting translations: %w", err)
			}
			if n >= MaxTranslations {
				return ErrTooManyTranslations
			}
			if err := q.CreateTemplateTranslation(ctx, store.CreateTemplateTranslationParams{
				TemplateID: tid, Locale: locale, Title: text.Title, Description: text.Description, Impact: text.Impact,
				Recommendation: text.Recommendation, Refs: text.References, Docs: text.Docs, DocsVersion: markdown.Version,
				UpdatedBy: a.UserID,
			}); err != nil {
				return fmt.Errorf("creating translation: %w", err)
			}
		default:
			changed := changedText(before, text)
			if len(changed) == 0 { // an unchanged save keeps the version
				out, err = get(ctx, q, a.UserID, tid)
				return err
			}
			details["changed"] = strings.Join(changed, ",")
			if err := q.UpdateTemplateTranslation(ctx, store.UpdateTemplateTranslationParams{
				Title: text.Title, Description: text.Description, Impact: text.Impact, Recommendation: text.Recommendation,
				Refs: text.References, Docs: text.Docs, DocsVersion: markdown.Version, UpdatedBy: a.UserID,
				TemplateID: tid, Locale: locale,
			}); err != nil {
				return fmt.Errorf("updating translation: %w", err)
			}
		}
		if err := q.TouchTemplate(ctx, store.TouchTemplateParams{UpdatedBy: a.UserID, ID: tid}); err != nil {
			return fmt.Errorf("updating template version: %w", err)
		}
		record(a.Event(audit.ActionTemplateTranslationPut, audit.OutcomeSuccess, tid, details))
		out, err = get(ctx, q, a.UserID, tid)
		return err
	})
	return out, err
}

// DeleteTranslation removes the translation of a template last read at
// version in locale; the source locale's translation stays.
func (s *Service) DeleteTranslation(ctx context.Context, a audit.Actor, tid id.ID, version uint32, locale string) (Template, error) {
	var out Template
	err := s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		before, err := lock(ctx, q, tid, version)
		if err != nil {
			return err
		}
		if locale == before.SourceLocale {
			return ErrSourceTranslation
		}
		if _, err := q.GetTemplateTranslation(ctx, store.GetTemplateTranslationParams{TemplateID: tid, Locale: locale}); errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return fmt.Errorf("reading translation: %w", err)
		}
		if err := q.DeleteTemplateTranslation(ctx, store.DeleteTemplateTranslationParams{TemplateID: tid, Locale: locale}); err != nil {
			return fmt.Errorf("deleting translation: %w", err)
		}
		if err := q.TouchTemplate(ctx, store.TouchTemplateParams{UpdatedBy: a.UserID, ID: tid}); err != nil {
			return fmt.Errorf("updating template version: %w", err)
		}
		record(a.Event(audit.ActionTemplateTranslationDelete, audit.OutcomeSuccess, tid, map[string]string{"locale": locale}))
		out, err = get(ctx, q, a.UserID, tid)
		return err
	})
	return out, err
}

// ClearSourceChanged records that the translation in locale matches the en text
// again, for a template last read at version. A translation without the mark is
// left as it is.
func (s *Service) ClearSourceChanged(ctx context.Context, a audit.Actor, tid id.ID, version uint32, locale string) (Template, error) {
	var out Template
	err := s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if _, err := lock(ctx, q, tid, version); err != nil {
			return err
		}
		tr, err := q.GetTemplateTranslation(ctx, store.GetTemplateTranslationParams{TemplateID: tid, Locale: locale})
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("reading translation: %w", err)
		}
		if tr.SourceChanged {
			if err := q.ClearTranslationSourceChanged(ctx, store.ClearTranslationSourceChangedParams{TemplateID: tid, Locale: locale}); err != nil {
				return fmt.Errorf("updating translation: %w", err)
			}
			if err := q.TouchTemplate(ctx, store.TouchTemplateParams{UpdatedBy: a.UserID, ID: tid}); err != nil {
				return fmt.Errorf("updating template version: %w", err)
			}
			record(a.Event(audit.ActionTemplateTranslationPut, audit.OutcomeSuccess, tid, map[string]string{
				"locale": locale, "created": "false", "changed": "source_changed",
			}))
		}
		out, err = get(ctx, q, a.UserID, tid)
		return err
	})
	return out, err
}

// Delete removes a template last read at version with its translations.
// Findings copied from it keep their text; their reference to the template
// is cleared (ON DELETE SET NULL).
func (s *Service) Delete(ctx context.Context, a audit.Actor, tid id.ID, version uint32) error {
	return s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		before, err := lock(ctx, q, tid, version)
		if err != nil {
			return err
		}
		n, err := q.CountTemplateTranslations(ctx, tid)
		if err != nil {
			return fmt.Errorf("counting translations: %w", err)
		}
		if err := q.DeleteTemplate(ctx, tid); err != nil {
			return fmt.Errorf("deleting template: %w", err)
		}
		record(a.Event(audit.ActionTemplateDelete, audit.OutcomeSuccess, tid, map[string]string{
			"severity": before.Severity, "translations": strconv.FormatInt(n, 10),
		}))
		return nil
	})
}

// changedText names the fields a translation update changes.
func changedText(before store.GetTemplateTranslationRow, t findings.Text) []string {
	var out []string
	for _, f := range []struct {
		name       string
		old, value string
	}{
		{"title", before.Title, t.Title},
		{"description", before.Description, t.Description},
		{"impact", before.Impact, t.Impact},
		{"recommendation", before.Recommendation, t.Recommendation},
		{"references", before.Refs, t.References},
	} {
		if f.old != f.value {
			out = append(out, f.name)
		}
	}
	return out
}

func lock(ctx context.Context, q *store.Queries, tid id.ID, version uint32) (store.LockTemplateRow, error) {
	r, err := q.LockTemplate(ctx, tid)
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrNotFound
	}
	if err != nil {
		return r, fmt.Errorf("locking template: %w", err)
	}
	if r.Version != version {
		return r, ErrVersionMismatch
	}
	return r, nil
}

func splitLocales(s string) []string {
	if s == "" {
		return []string{}
	}
	return strings.Split(s, ",")
}

// inTx runs a change and its audit events in one transaction.
func (s *Service) inTx(ctx context.Context, fn func(q *store.Queries, record func(audit.Event)) error) error {
	return s.audit.Atomic(ctx, func(tx *sql.Tx, record func(audit.Event)) error {
		return fn(s.q.WithTx(tx), record)
	})
}
