package library

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/go-sql-driver/mysql"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/cwe"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/findings"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/markdown"
	"github.com/synt0x-lab/pentmax/internal/vulnatrix"
)

// VulnatrixOrigin is where an imported template comes from.
type VulnatrixOrigin struct {
	findings.Origin
	// LocalEdit: the en text or the CWE was changed here since the import.
	LocalEdit bool
	// Retired is set when a release withdrew the finding.
	Retired *vulnatrix.Retired
}

// VulnatrixStatus says what a release means for one of its findings.
type VulnatrixStatus string

// The statuses. Those without an action are never written.
const (
	// VulnatrixNew: no template yet (ActionCreate).
	VulnatrixNew VulnatrixStatus = "new"
	// VulnatrixChanged: the release has other content (ActionUpdate).
	VulnatrixChanged VulnatrixStatus = "changed"
	// VulnatrixLocalEdit: the text or the CWE was changed here, so the
	// template stays unless it is overwritten (ActionOverwrite).
	VulnatrixLocalEdit VulnatrixStatus = "local_edit"
	// VulnatrixRetire: the release withdraws the finding of an existing
	// template (ActionRetire).
	VulnatrixRetire VulnatrixStatus = "retire"
	// VulnatrixUnchanged: the template already has the content.
	VulnatrixUnchanged VulnatrixStatus = "unchanged"
	// VulnatrixOlder: the template comes from a newer release.
	VulnatrixOlder VulnatrixStatus = "older"
	// VulnatrixRetired: withdrawn, and there is no template to mark.
	VulnatrixRetired VulnatrixStatus = "retired"
	// VulnatrixNotApproved: the text was not reviewed.
	VulnatrixNotApproved VulnatrixStatus = "not_approved"
)

// VulnatrixAction is what an admin decides for a finding of a release.
type VulnatrixAction string

// The actions, each for one status.
const (
	ActionCreate    VulnatrixAction = "create"
	ActionUpdate    VulnatrixAction = "update"
	ActionOverwrite VulnatrixAction = "overwrite"
	ActionRetire    VulnatrixAction = "retire"
)

var actionOf = map[VulnatrixStatus]VulnatrixAction{
	VulnatrixNew: ActionCreate, VulnatrixChanged: ActionUpdate, VulnatrixLocalEdit: ActionOverwrite, VulnatrixRetire: ActionRetire,
}

// VulnatrixPreview is what an import of a release would do.
type VulnatrixPreview struct {
	Release *vulnatrix.Release
	// VerifyCommand checks the signature of the release.
	VerifyCommand string
	// Items are the findings in the order of the release.
	Items []VulnatrixItem
}

// VulnatrixItem is a finding of a release beside its template.
type VulnatrixItem struct {
	vulnatrix.Item
	Status VulnatrixStatus
	// Changes name what the release has differently from the template: title,
	// description, impact, recommendation, references, cwe, internal_note and
	// retired.
	Changes []string
	// SourceChanged: the text or CWE of the release differs from what was
	// imported before, whatever was edited here.
	SourceChanged bool
	// Template is the existing template, nil without one.
	Template *VulnatrixTemplate
}

// VulnatrixTemplate is the state of an imported template.
type VulnatrixTemplate struct {
	ID       id.ID
	Version  uint32
	Release  string
	Severity findings.Severity
	Text     findings.TextInput
	CWE      *cwe.Entry
	// hash is the stored hash of the last import.
	hash []byte
}

// VulnatrixDecision chooses an item of the preview.
type VulnatrixDecision struct {
	ID     string
	Action VulnatrixAction
	// TemplateVersion is the version of the template in the preview, 0 for
	// ActionCreate.
	TemplateVersion uint32
	// Severity is required for ActionCreate: Vulnatrix gives none, because it
	// depends on the environment. Other actions keep the template's.
	Severity string
}

// VulnatrixImport is the input of ImportVulnatrix.
type VulnatrixImport struct {
	Files vulnatrix.Files
	// SignatureConfirmed: the admin says to have checked the signature.
	SignatureConfirmed bool
	Decisions          []VulnatrixDecision
}

// VulnatrixResult counts what an import did.
type VulnatrixResult struct {
	Created, Updated, Overwritten, Retired int
	// Confirmed templates already had the content of the newer release; only
	// their release was moved on.
	Confirmed int
}

// Reasons of a DecisionError (stable, part of the API).
const (
	ReasonUnknownItem      = "unknown_item"
	ReasonUnknownAction    = "unknown_action"
	ReasonSeverityRequired = "severity_required"
	ReasonNotApproved      = "not_approved"
	ReasonRetired          = "retired"
)

// DecisionError refuses the decisions of an import; none was applied.
type DecisionError struct{ Problems []DecisionProblem }

// DecisionProblem is a decision that cannot be applied, with the reasons above
// and those of findings (unknown_severity, not_applicable, duplicate).
type DecisionProblem struct{ ID, Reason string }

func (e *DecisionError) Error() string {
	return fmt.Sprintf("%d decisions of the import are not valid", len(e.Problems))
}

// StaleError means that templates changed since the preview, so that its
// decisions no longer hold; none was applied.
type StaleError struct{ IDs []string }

func (e *StaleError) Error() string {
	return fmt.Sprintf("%d templates changed since the preview", len(e.IDs))
}

// preparedItem is an item with its text normalized as it is stored.
type preparedItem struct {
	vulnatrix.Item
	text findings.Text
	hash [sha256.Size]byte
}

// prepare reads a release and normalizes its texts on behalf of user.
func prepare(ctx context.Context, user id.ID, f vulnatrix.Files) (*vulnatrix.Release, []preparedItem, error) {
	r, err := vulnatrix.Parse(f)
	if err != nil {
		return nil, nil, err
	}
	out := make([]preparedItem, 0, len(r.Items))
	for i, it := range r.Items {
		text, err := findings.NormalizeText(ctx, user, it.Text)
		if err != nil {
			var fe *FieldError
			if errors.As(err, &fe) {
				return nil, nil, &vulnatrix.FileError{
					File: vulnatrix.DatasetFile, Reason: vulnatrix.ReasonInvalid, Path: fmt.Sprintf("findings[%d].%s", i, fe.Field),
				}
			}
			return nil, nil, err
		}
		it.Text = findings.TextInput{
			Title: text.Title, Description: text.Description, Impact: text.Impact,
			Recommendation: text.Recommendation, References: text.References,
		}
		out = append(out, preparedItem{Item: it, text: text, hash: vulnatrix.Hash(it.Text, it.CWE)})
	}
	return r, out, nil
}

// PreviewVulnatrix says what importing a release would do. Nothing is stored:
// the import gets the files again and checks everything again.
func (s *Service) PreviewVulnatrix(ctx context.Context, a audit.Actor, f vulnatrix.Files) (VulnatrixPreview, error) {
	r, items, err := prepare(ctx, a.UserID, f)
	if err != nil {
		return VulnatrixPreview{}, err
	}
	command, err := vulnatrix.VerifyCommand(r.Version)
	if err != nil {
		return VulnatrixPreview{}, err
	}
	rows, err := s.q.ListVulnatrixTemplates(ctx)
	if err != nil {
		return VulnatrixPreview{}, fmt.Errorf("listing imported templates: %w", err)
	}
	stored := byVulnatrixID(rows)
	out := VulnatrixPreview{Release: r, VerifyCommand: command, Items: make([]VulnatrixItem, 0, len(items))}
	for _, it := range items {
		v, err := compare(r.Version, it, stored[it.ID])
		if err != nil {
			return VulnatrixPreview{}, err
		}
		out.Items = append(out.Items, v)
	}
	return out, nil
}

func byVulnatrixID(rows []store.ListVulnatrixTemplatesRow) map[string]*store.ListVulnatrixTemplatesRow {
	out := make(map[string]*store.ListVulnatrixTemplatesRow, len(rows))
	for i := range rows {
		out[rows[i].VulnatrixID.String] = &rows[i]
	}
	return out
}

// compare decides what a release means for a finding, given its template (nil
// without one).
func compare(release string, it preparedItem, t *store.ListVulnatrixTemplatesRow) (VulnatrixItem, error) {
	out := VulnatrixItem{Item: it.Item}
	if t != nil {
		out.Template = &VulnatrixTemplate{
			ID: t.ID, Version: t.Version, Release: t.VulnatrixVersion, Severity: findings.Severity(t.Severity),
			Text: rowText(t), CWE: findings.StoredCWE(t.Cwe), hash: t.VulnatrixHash,
		}
		o, err := findings.StoredOrigin(t.VulnatrixID.String, t.VulnatrixVersion, t.VulnatrixNote)
		if err != nil {
			return out, err
		}
		out.Changes = changes(it, t, o.Note)
		out.SourceChanged = !bytes.Equal(it.hash[:], t.VulnatrixHash)
	}
	switch {
	case !it.Approved:
		out.Status = VulnatrixNotApproved
	case t == nil && it.Retired != nil:
		out.Status = VulnatrixRetired
	case t == nil:
		out.Status = VulnatrixNew
	case vulnatrix.CompareVersions(release, t.VulnatrixVersion) < 0:
		out.Status = VulnatrixOlder
	case it.Retired != nil:
		// The text of a withdrawn finding is not taken over: the template only
		// gets the mark, so an edit made here is not in the way either.
		out.Status = VulnatrixUnchanged
		if slices.Contains(out.Changes, "retired") {
			out.Status, out.Changes = VulnatrixRetire, []string{"retired"}
		}
	case len(out.Changes) == 0:
		out.Status = VulnatrixUnchanged
	case edited(t, it.hash):
		out.Status = VulnatrixLocalEdit
	default:
		out.Status = VulnatrixChanged
	}
	return out, nil
}

// edited reports whether the text or the CWE of a template was changed here
// since the import, to something else than what the release has.
func edited(t *store.ListVulnatrixTemplatesRow, release [sha256.Size]byte) bool {
	now := vulnatrix.Hash(rowText(t), int(t.Cwe.Int32))
	return !bytes.Equal(now[:], t.VulnatrixHash) && now != release
}

func rowText(t *store.ListVulnatrixTemplatesRow) findings.TextInput {
	return findings.TextInput{
		Title: t.Title, Description: t.Description, Impact: t.Impact, Recommendation: t.Recommendation, References: t.Refs,
	}
}

// changes names what a release has differently from a template.
func changes(it preparedItem, t *store.ListVulnatrixTemplatesRow, note findings.InternalNote) []string {
	var out []string
	for _, f := range []struct {
		name string
		same bool
	}{
		{"title", it.Text.Title == t.Title},
		{"description", it.Text.Description == t.Description},
		{"impact", it.Text.Impact == t.Impact},
		{"recommendation", it.Text.Recommendation == t.Recommendation},
		{"references", it.Text.References == t.Refs},
		{"cwe", it.CWE == int(t.Cwe.Int32)},
		{"internal_note", reflect.DeepEqual(it.Note, note)},
		{"retired", retiredOf(it.Retired) == vulnatrix.Retired{Since: t.RetiredSince, Reason: t.RetiredReason, ReplacedBy: t.RetiredReplacedBy}},
	} {
		if !f.same {
			out = append(out, f.name)
		}
	}
	return out
}

func retiredOf(r *vulnatrix.Retired) vulnatrix.Retired {
	if r == nil {
		return vulnatrix.Retired{}
	}
	return *r
}

// textFields are the changes that make the other translations out of date.
var textFields = []string{"title", "description", "impact", "recommendation", "references"}

// ImportVulnatrix applies the decisions about a release: all of them or, when
// one cannot be applied or a chosen template changed since the preview, none.
func (s *Service) ImportVulnatrix(ctx context.Context, a audit.Actor, in VulnatrixImport) (VulnatrixResult, error) {
	r, items, err := prepare(ctx, a.UserID, in.Files)
	if err != nil {
		return VulnatrixResult{}, err
	}
	decisions, err := checkDecisions(items, in.Decisions)
	if err != nil {
		return VulnatrixResult{}, err
	}
	var res VulnatrixResult
	err = s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		locked, err := q.LockVulnatrixTemplates(ctx)
		if err != nil {
			return fmt.Errorf("locking imported templates: %w", err)
		}
		rows := make([]store.ListVulnatrixTemplatesRow, 0, len(locked))
		for _, l := range locked {
			rows = append(rows, store.ListVulnatrixTemplatesRow(l))
		}
		stored := byVulnatrixID(rows)
		// Every decision is checked before the first change.
		compared := make([]VulnatrixItem, 0, len(items))
		stale := &StaleError{}
		creates := 0
		for _, it := range items {
			v, err := compare(r.Version, it, stored[it.ID])
			if err != nil {
				return err
			}
			compared = append(compared, v)
			d, chosen := decisions[it.ID]
			if !chosen {
				continue
			}
			var version uint32
			if v.Template != nil {
				version = v.Template.Version
			}
			if actionOf[v.Status] != d.Action || version != d.TemplateVersion {
				stale.IDs = append(stale.IDs, it.ID)
			}
			if d.Action == ActionCreate {
				creates++
			}
		}
		if len(stale.IDs) > 0 {
			return stale
		}
		if creates > 0 {
			if n, err := q.CountTemplates(ctx); err != nil {
				return fmt.Errorf("counting templates: %w", err)
			} else if n+int64(creates) > MaxTemplates {
				return ErrTooMany
			}
		}
		w := importer{q: q, a: a, record: record, release: r.Version, res: &res}
		for i, it := range items {
			if err := w.apply(ctx, it, compared[i], decisions[it.ID]); err != nil {
				return err
			}
		}
		record(a.Event(audit.ActionVulnatrixImport, audit.OutcomeSuccess, id.ID{}, map[string]string{
			"version": r.Version, "checksums_sha256": r.ChecksumsSHA256, "dataset_sha256": r.DatasetSHA256,
			"signature_confirmed": strconv.FormatBool(in.SignatureConfirmed),
			"created":             strconv.Itoa(res.Created), "updated": strconv.Itoa(res.Updated), "overwritten": strconv.Itoa(res.Overwritten),
			"retired": strconv.Itoa(res.Retired), "confirmed": strconv.Itoa(res.Confirmed),
		}))
		return nil
	})
	var me *mysql.MySQLError
	if errors.As(err, &me) && (me.Number == mysqlDuplicateEntry || me.Number == mysqlDeadlock) {
		// Another import of the same findings was faster.
		err = &StaleError{}
	}
	if err != nil {
		return VulnatrixResult{}, err
	}
	return res, nil
}

// MySQL error numbers.
const (
	mysqlDuplicateEntry = 1062
	mysqlDeadlock       = 1213
)

// checkDecisions checks what does not depend on the stored templates.
func checkDecisions(items []preparedItem, in []VulnatrixDecision) (map[string]VulnatrixDecision, error) {
	byID := make(map[string]*preparedItem, len(items))
	for i := range items {
		byID[items[i].ID] = &items[i]
	}
	bad := &DecisionError{}
	out := make(map[string]VulnatrixDecision, len(in))
	for i, d := range in {
		it := byID[d.ID]
		if it == nil {
			// The ID may be anything: it is named by its place.
			bad.Problems = append(bad.Problems, DecisionProblem{ID: fmt.Sprintf("items[%d]", i), Reason: ReasonUnknownItem})
			continue
		}
		reason := ""
		_, twice := out[d.ID]
		switch {
		case twice:
			reason = findings.ReasonDuplicate
		case !slices.Contains([]VulnatrixAction{ActionCreate, ActionUpdate, ActionOverwrite, ActionRetire}, d.Action):
			reason = ReasonUnknownAction
		case !it.Approved:
			reason = ReasonNotApproved
		case it.Retired != nil && d.Action != ActionRetire:
			reason = ReasonRetired
		case d.Action != ActionCreate && d.Severity != "":
			reason = findings.ReasonNotApplicable
		case d.Action == ActionCreate && d.Severity == "":
			reason = ReasonSeverityRequired
		case d.Action == ActionCreate && !slices.Contains(findings.Severities, findings.Severity(d.Severity)):
			reason = findings.ReasonUnknownSeverity
		}
		if reason != "" {
			bad.Problems = append(bad.Problems, DecisionProblem{ID: d.ID, Reason: reason})
		}
		out[d.ID] = d
	}
	if len(bad.Problems) > 0 {
		return nil, bad
	}
	return out, nil
}

// importer writes checked decisions inside the transaction of an import.
type importer struct {
	q       *store.Queries
	a       audit.Actor
	record  func(audit.Event)
	release string
	res     *VulnatrixResult
}

// apply writes one item; d is zero for one that was not chosen.
func (w *importer) apply(ctx context.Context, it preparedItem, v VulnatrixItem, d VulnatrixDecision) error {
	switch d.Action {
	case ActionCreate:
		w.res.Created++
		return w.create(ctx, it, d.Severity)
	case ActionUpdate:
		w.res.Updated++
		return w.update(ctx, it, v)
	case ActionOverwrite:
		w.res.Overwritten++
		return w.update(ctx, it, v)
	case ActionRetire:
		w.res.Retired++
		return w.retire(ctx, it, v)
	}
	// The template already has the content of this newer release. Without the
	// step, a release in between could take it back.
	if v.Status == VulnatrixUnchanged && vulnatrix.CompareVersions(w.release, v.Template.Release) > 0 {
		w.res.Confirmed++
		hash := it.hash[:]
		if it.Retired != nil { // the text of a withdrawn finding was not compared
			hash = v.Template.hash
		}
		if err := w.q.ConfirmTemplateVulnatrix(ctx, store.ConfirmTemplateVulnatrixParams{
			VulnatrixVersion: w.release, VulnatrixHash: hash, ID: v.Template.ID,
		}); err != nil {
			return fmt.Errorf("confirming template: %w", err)
		}
	}
	return nil
}

func nullCWE(n int) sql.NullInt32 {
	return sql.NullInt32{Int32: int32(n), Valid: n > 0} //nolint:gosec // G115: an ID of the pinned list.
}

func (w *importer) create(ctx context.Context, it preparedItem, severity string) error {
	tid, err := id.New()
	if err != nil {
		return err
	}
	note, err := json.Marshal(it.Note)
	if err != nil {
		return err
	}
	if err := w.q.CreateVulnatrixTemplate(ctx, store.CreateVulnatrixTemplateParams{
		ID: tid, Severity: severity, Cwe: nullCWE(it.CWE),
		VulnatrixID: sql.NullString{String: it.ID, Valid: true}, VulnatrixVersion: w.release, VulnatrixNote: note, VulnatrixHash: it.hash[:],
		CreatedBy: w.a.UserID, UpdatedBy: w.a.UserID,
	}); err != nil {
		return fmt.Errorf("creating template: %w", err)
	}
	if err := w.q.CreateTemplateTranslation(ctx, store.CreateTemplateTranslationParams{
		TemplateID: tid, Locale: findings.FallbackLocale, Title: it.text.Title, Description: it.text.Description, Impact: it.text.Impact,
		Recommendation: it.text.Recommendation, Refs: it.text.References, Docs: it.text.Docs, DocsVersion: markdown.Version,
		UpdatedBy: w.a.UserID,
	}); err != nil {
		return fmt.Errorf("creating translation: %w", err)
	}
	w.event(audit.ActionTemplateCreate, tid, it.ID, map[string]string{
		"source_locale": findings.FallbackLocale, "severity": severity, "severity_source": string(findings.SourceManual),
	})
	return nil
}

func (w *importer) event(action string, tid id.ID, vid string, details map[string]string) {
	details["origin"], details["vulnatrix_id"], details["vulnatrix_version"] = "vulnatrix", vid, w.release
	w.record(w.a.Event(action, audit.OutcomeSuccess, tid, details))
}

// update brings a template in line with the release. Its severity and its
// other translations stay; the latter are marked when the text changed.
func (w *importer) update(ctx context.Context, it preparedItem, v VulnatrixItem) error {
	note, err := json.Marshal(it.Note)
	if err != nil {
		return err
	}
	t := v.Template
	if slices.ContainsFunc(v.Changes, func(c string) bool { return slices.Contains(textFields, c) }) {
		if err := w.q.UpdateTemplateTranslation(ctx, store.UpdateTemplateTranslationParams{
			Title: it.text.Title, Description: it.text.Description, Impact: it.text.Impact, Recommendation: it.text.Recommendation,
			Refs: it.text.References, Docs: it.text.Docs, DocsVersion: markdown.Version, UpdatedBy: w.a.UserID,
			TemplateID: t.ID, Locale: findings.FallbackLocale,
		}); err != nil {
			return fmt.Errorf("updating translation: %w", err)
		}
		if err := w.q.MarkTranslationsSourceChanged(ctx, t.ID); err != nil {
			return fmt.Errorf("marking translations: %w", err)
		}
	}
	if err := w.q.SetTemplateVulnatrix(ctx, store.SetTemplateVulnatrixParams{
		Cwe: nullCWE(it.CWE), VulnatrixVersion: w.release, VulnatrixNote: note, VulnatrixHash: it.hash[:], UpdatedBy: w.a.UserID, ID: t.ID,
	}); err != nil {
		return fmt.Errorf("updating template: %w", err)
	}
	details := map[string]string{"changed": strings.Join(v.Changes, ","), "severity": string(t.Severity)}
	if v.Status == VulnatrixLocalEdit {
		details["overwrote_local_edit"] = "true"
	}
	w.event(audit.ActionTemplateUpdate, t.ID, it.ID, details)
	return nil
}

// retire marks a template whose finding the release withdrew.
func (w *importer) retire(ctx context.Context, it preparedItem, v VulnatrixItem) error {
	if err := w.q.RetireVulnatrixTemplate(ctx, store.RetireVulnatrixTemplateParams{
		VulnatrixVersion: w.release, RetiredSince: it.Retired.Since, RetiredReason: it.Retired.Reason, RetiredReplacedBy: it.Retired.ReplacedBy,
		UpdatedBy: w.a.UserID, ID: v.Template.ID,
	}); err != nil {
		return fmt.Errorf("retiring template: %w", err)
	}
	w.event(audit.ActionTemplateUpdate, v.Template.ID, it.ID, map[string]string{
		"changed": strings.Join(v.Changes, ","), "severity": string(v.Template.Severity),
	})
	return nil
}

// vulnatrixOrigin reads where t comes from, nil for a template that was not
// imported.
func vulnatrixOrigin(r store.GetTemplateRow, t Template) (*VulnatrixOrigin, error) {
	o, err := findings.StoredOrigin(r.VulnatrixID.String, r.VulnatrixVersion, r.VulnatrixNote)
	if err != nil || o == nil {
		return nil, err
	}
	out := &VulnatrixOrigin{Origin: *o}
	if r.RetiredSince != "" {
		out.Retired = &vulnatrix.Retired{Since: r.RetiredSince, Reason: r.RetiredReason, ReplacedBy: r.RetiredReplacedBy}
	}
	for _, tr := range t.Translations {
		if tr.Locale == findings.FallbackLocale {
			now := vulnatrix.Hash(findings.TextInput{
				Title: tr.Title, Description: tr.Description, Impact: tr.Impact, Recommendation: tr.Recommendation, References: tr.References,
			}, int(r.Cwe.Int32))
			out.LocalEdit = !bytes.Equal(now[:], r.VulnatrixHash)
		}
	}
	return out, nil
}
