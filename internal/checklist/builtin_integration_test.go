//go:build integration

package checklist_test

import (
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/synt0x-lab/pentmax/internal/checklist"
	"github.com/synt0x-lab/pentmax/internal/id"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// builtins returns the built-in templates of the list by key.
func (e *env) builtins(t *testing.T) map[string]checklist.TemplateSummary {
	t.Helper()
	list, err := e.svc.ListTemplates(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]checklist.TemplateSummary{}
	for _, s := range list {
		if s.Builtin() {
			out[s.BuiltinKey] = s
		}
	}
	return out
}

func TestBuiltinTemplatesInstallOnceAndStayReadOnly(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()

	// An own template exists before the first install (an existing database).
	own, err := e.svc.CreateTemplate(ctx, e.pete, checklist.TemplateInput{
		Name: "Own", Content: checklist.Content{Sections: []checklist.Section{{Title: "S", Items: []checklist.Item{{Title: "I"}}}}},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Several instances starting at once on a fresh database.
	var wg sync.WaitGroup
	errs := make([]error, 3)
	for i := range errs {
		wg.Go(func() { errs[i] = e.svc.InstallBuiltins(ctx, quiet) })
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		t.Fatal(err)
	}
	first := e.builtins(t)
	want := map[string]int{
		"owasp-wstg": 136, "owasp-asvs-5-l1": 70, "owasp-asvs-5-l2": 253, "owasp-asvs-5-l3": 345, "owasp-masvs-2": 24,
	}
	if len(first) != len(want) {
		t.Fatalf("%d built-in templates, want %d", len(first), len(want))
	}
	for key, items := range want {
		s := first[key]
		if s.ItemCount != items || s.Version != 1 || s.Source == nil || s.Source.License != "CC BY-SA 4.0" {
			t.Errorf("%s: %+v", key, s)
		}
	}

	// A second start changes nothing.
	if err := e.svc.InstallBuiltins(ctx, quiet); err != nil {
		t.Fatal(err)
	}
	for key, s := range e.builtins(t) {
		if s.Version != 1 || !s.UpdatedAt.Equal(first[key].UpdatedAt) {
			t.Errorf("%s changed on a second start: %+v", key, s)
		}
	}
	if got, err := e.svc.GetTemplate(ctx, own.ID); err != nil || got.Version != own.Version {
		t.Errorf("own template after install: %+v, %v", got, err)
	}

	wstg, err := e.svc.GetTemplate(ctx, first["owasp-wstg"].ID)
	if err != nil {
		t.Fatal(err)
	}
	if wstg.CreatedBy != nil || wstg.UpdatedBy != nil || !strings.Contains(wstg.Description, "CC BY-SA 4.0") {
		t.Errorf("built-in template: %+v", wstg.TemplateSummary)
	}

	// Built-ins refuse changes and deletion, also with the right version.
	in := checklist.TemplateInput{Name: "Mine now", Content: wstg.Content}
	if _, err := e.svc.UpdateTemplate(ctx, e.pete, wstg.ID, wstg.Version, in); !errors.Is(err, checklist.ErrBuiltin) {
		t.Errorf("update of a built-in: %v", err)
	}
	if err := e.svc.DeleteTemplate(ctx, e.ada, wstg.ID, wstg.Version); !errors.Is(err, checklist.ErrBuiltin) {
		t.Errorf("delete of a built-in: %v", err)
	}
	if got, _ := e.svc.GetTemplate(ctx, wstg.ID); got.Name != wstg.Name || got.Version != wstg.Version {
		t.Errorf("built-in changed: %+v", got.TemplateSummary)
	}

	// A copy is an own template with the attribution and a change note.
	cp, err := e.svc.CopyTemplate(ctx, e.pete, wstg.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	if cp.Builtin() || cp.Source != nil || cp.CreatedBy == nil || cp.CreatedBy.ID != e.pete.UserID ||
		cp.Name != "Copy of "+wstg.Name || cp.ItemCount != 136 {
		t.Errorf("copy: %+v", cp.TemplateSummary)
	}
	if !strings.HasPrefix(cp.Description, wstg.Description) || !strings.Contains(cp.Description, "may have been changed") {
		t.Errorf("copy description: %q", cp.Description)
	}
	cp.Content.Sections = cp.Content.Sections[:1]
	edited, err := e.svc.UpdateTemplate(ctx, e.pete, cp.ID, cp.Version, checklist.TemplateInput{
		Name: "WSTG recon only", Description: cp.Description, Content: cp.Content,
	})
	if err != nil || edited.ItemCount != 9 {
		t.Errorf("edit of the copy: %+v, %v", edited.TemplateSummary, err)
	}
	if named, err := e.svc.CopyTemplate(ctx, e.pete, own.ID, "Second own"); err != nil || named.Name != "Second own" ||
		named.Description != own.Description {
		t.Errorf("copy of an own template: %+v, %v", named.TemplateSummary, err)
	}
	missing, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.CopyTemplate(ctx, e.pete, missing, ""); !errors.Is(err, checklist.ErrNotFound) {
		t.Errorf("copy of a missing template: %v", err)
	}
}

func TestBuiltinUpgradeKeepsExistingChecklists(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()

	if err := e.svc.InstallBuiltins(ctx, quiet); err != nil {
		t.Fatal(err)
	}
	masvs := e.builtins(t)["owasp-masvs-2"]
	run, err := e.svc.CreateRun(ctx, e.peteSc, e.pete, e.own, masvs.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	item := run.Items[0]
	if _, err := e.svc.UpdateItem(ctx, e.peteSc, e.pete, e.own, run.ID, item.ID, item.Version, checklist.ItemInput{
		Status: checklist.StatusPassed, Note: "checked",
	}); err != nil {
		t.Fatal(err)
	}

	// A release with a newer source version: one item fewer, a new title.
	list, err := checklist.Builtins()
	if err != nil {
		t.Fatal(err)
	}
	var next checklist.Builtin
	for _, b := range list {
		if b.Key == "owasp-masvs-2" {
			next = b
		}
	}
	next.Source.Version = "2.2.0"
	next.Name = "OWASP MASVS 2.2.0 – mobile application controls"
	first := next.Content.Sections[0]
	next.Content.Sections[0] = checklist.Section{Title: first.Title, Items: first.Items[1:]}
	if err := e.svc.InstallBuiltinForTest(ctx, quiet, next); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.InstallBuiltinForTest(ctx, quiet, next); err != nil { // and once more: no change
		t.Fatal(err)
	}
	up, err := e.svc.GetTemplate(ctx, masvs.ID)
	if err != nil {
		t.Fatal(err)
	}
	if up.Version != 2 || up.ItemCount != 23 || up.Name != next.Name || up.Source.Version != "2.2.0" {
		t.Errorf("upgraded template: %+v %+v", up.TemplateSummary, up.Source)
	}

	// The checklist made before keeps its items, statuses and template link.
	old, err := e.svc.GetRun(ctx, e.peteSc, e.pete.UserID, e.own, run.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(old.Items) != 24 || old.Items[0].Status != checklist.StatusPassed || old.Items[0].Ref != item.Ref ||
		old.TemplateVersion != 1 || old.TemplateID == nil || *old.TemplateID != masvs.ID {
		t.Errorf("checklist after the upgrade: %d items, %+v", len(old.Items), old.Run)
	}
	// It still works.
	it := old.Items[1]
	if _, err := e.svc.UpdateItem(ctx, e.peteSc, e.pete, e.own, run.ID, it.ID, it.Version, checklist.ItemInput{
		Status: checklist.StatusNotApplicable,
	}); err != nil {
		t.Errorf("item change after the upgrade: %v", err)
	}
	// A new checklist copies the new version.
	fresh, err := e.svc.CreateRun(ctx, e.peteSc, e.pete, e.own, masvs.ID, "Mobile v2")
	if err != nil {
		t.Fatal(err)
	}
	if len(fresh.Items) != 23 || fresh.TemplateVersion != 2 {
		t.Errorf("new checklist: %d items, version %d", len(fresh.Items), fresh.TemplateVersion)
	}
}
