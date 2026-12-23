package findings

import (
	"context"
	"fmt"
	"slices"
	"strconv"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/lifecycle"
	"github.com/synt0x-lab/pentmax/internal/markdown"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/scope"
	"github.com/synt0x-lab/pentmax/internal/validate"
)

// MaxImportKey is the length of a tool issue's identifier (findings
// column import_key).
const MaxImportKey = 64

// Prepared is a validated finding of a tool import, ready for
// CreateImported.
type Prepared struct {
	v   normalized
	key string
}

// Prepare validates in for a tool import on behalf of user and parses its
// Markdown, with the rules of a finding created by hand. A *FieldError
// names the invalid field. Scope warnings are acknowledged for the import
// as a whole (CreateImported), so in carries none; nor does it name a CWE
// (the importers do not read one).
func Prepare(ctx context.Context, user id.ID, in Input, importKey string) (Prepared, error) {
	in.Acknowledge, in.Reason, in.TranslationNeeded, in.CWE = nil, "", nil, nil
	if k, ok := validate.Line(importKey, 1, MaxImportKey); !ok || k != importKey {
		return Prepared{}, fieldErr("import_key", ReasonInvalid)
	}
	v, err := normalize(ctx, user, in)
	if err != nil {
		return Prepared{}, err
	}
	// Imported text references no evidence: a new finding has none.
	if err := v.checkRefs(nil); err != nil {
		return Prepared{}, err
	}
	return Prepared{v: v, key: importKey}, nil
}

// ImportWarnings returns the distinct scope warning codes the assets of
// items raise against scope, sorted: what CreateImported requires to be
// acknowledged.
func ImportWarnings(items []Prepared, entries []scope.Entry) []string {
	var raised []string
	for _, it := range items {
		_, codes := assetWarnings(it.v.assets, entries)
		raised = append(raised, codes...)
	}
	slices.Sort(raised)
	return slices.Compact(raised)
}

// assetWarnings returns the code to store per asset (empty when in scope)
// and the distinct codes, sorted.
func assetWarnings(assets []scope.Target, entries []scope.Entry) (ack, codes []string) {
	ack = make([]string, len(assets))
	for i, t := range assets {
		cov := scope.Coverage(t, entries)
		if cov == scope.CoverageIn {
			continue
		}
		ack[i] = warningCode(cov)
		codes = append(codes, ack[i])
	}
	slices.Sort(codes)
	return ack, slices.Compact(codes)
}

// CreateImported creates prepared findings in the caller's transaction q,
// in which the caller locked engagement eid through sc (LockEngagement),
// and records their audit events through record. The scope warnings of
// their assets, against the scope as it is in the transaction, are
// acknowledged as a whole: acknowledge must list exactly the distinct codes
// (ImportWarnings), else a *WarningsError lists them, and a reason is
// required with any. Every finding with warnings gets its timeline entry
// with that reason, like a finding created by hand. It returns the IDs of
// the new findings, in the order of items.
func (s *Service) CreateImported(ctx context.Context, q *store.Queries, record func(audit.Event), sc policy.InternalScope,
	a audit.Actor, eid, importID id.ID, items []Prepared, acknowledge []string, reason string,
) ([]id.ID, error) {
	n, err := q.CountFindings(ctx, eid)
	if err != nil {
		return nil, fmt.Errorf("counting findings: %w", err)
	}
	if n+int64(len(items)) > MaxFindings {
		return nil, ErrTooMany
	}
	entries, err := scopeEntries(ctx, q, sc, eid)
	if err != nil {
		return nil, err
	}
	raised := ImportWarnings(items, entries)
	if !lifecycle.Acknowledges(acknowledge, raised) {
		if raised == nil {
			raised = []string{}
		}
		return nil, &WarningsError{Warnings: raised}
	}
	reason, ok := validate.Text(reason, lifecycle.MaxReason)
	if !ok {
		return nil, fieldErr("reason", ReasonInvalid)
	}
	if len(raised) > 0 && reason == "" {
		return nil, fieldErr("reason", ReasonRequired)
	}
	ids := make([]id.ID, 0, len(items))
	for _, it := range items {
		v := it.v
		fid, err := id.New()
		if err != nil {
			return nil, err
		}
		ack, codes := assetWarnings(v.assets, entries)
		vector, tenths := cvssColumns(v.cvss)
		if err := q.CreateFinding(ctx, store.CreateFindingParams{
			ID: fid, EngagementID: eid, Title: v.title, Severity: string(v.severity),
			CvssVector: vector, CvssTenths: tenths, SeveritySource: string(v.source), SeverityReason: v.severityReason,
			ImportKey: it.key, Description: v.description, Impact: v.impact, Recommendation: v.recommendation,
			Refs: v.references, Docs: v.docs, DocsVersion: markdown.Version, CreatedBy: a.UserID, UpdatedBy: a.UserID,
		}); err != nil {
			return nil, fmt.Errorf("creating finding: %w", err)
		}
		if err := writeAssets(ctx, q, eid, fid, v.assets, ack); err != nil {
			return nil, err
		}
		if err := AddEditor(ctx, q, eid, fid, a.UserID); err != nil {
			return nil, err
		}
		details, err := s.recordAcknowledgement(ctx, q, a, eid, fid, lifecycle.KindFindingScope, codes, reason)
		if err != nil {
			return nil, err
		}
		details["finding_id"], details["severity"], details["assets"] = fid.String(), string(v.severity), strconv.Itoa(len(v.assets))
		details["severity_source"] = string(v.source)
		details["import_id"] = importID.String()
		record(a.Event(audit.ActionFindingCreate, audit.OutcomeSuccess, eid, details))
		ids = append(ids, fid)
	}
	return ids, nil
}

// ImportKeys returns the tool issues the engagement's findings were
// imported from.
func ImportKeys(ctx context.Context, q *store.Queries, sc policy.InternalScope, eid id.ID) (map[string]bool, error) {
	keys, err := q.ListFindingImportKeys(ctx, store.ListFindingImportKeysParams{EngagementID: eid, ScopeAll: sc.SQLAll(), ScopeUserID: sc.UserID})
	if err != nil {
		return nil, fmt.Errorf("listing import keys: %w", err)
	}
	out := make(map[string]bool, len(keys))
	for _, k := range keys {
		out[k] = true
	}
	return out, nil
}
