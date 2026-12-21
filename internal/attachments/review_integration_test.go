//go:build integration

package attachments_test

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/synt0x-lab/pentmax/internal/attachments"
	"github.com/synt0x-lab/pentmax/internal/findings"
	"github.com/synt0x-lab/pentmax/internal/id"
)

// TestEvidenceOfLockedFindingDoesNotChange: once a finding is final (or in
// review), its evidence can be neither uploaded, captioned, reordered nor
// deleted, and a refused upload stores nothing. Reading still works.
// Every change of evidence makes the user an editor.
func TestEvidenceOfLockedFindingDoesNotChange(t *testing.T) {
	t.Parallel()
	e := newEnv(t, newVolume(t))
	ctx := t.Context()
	f := e.finding(t, "Stored XSS")
	ev := e.uploadEvidence(t, f.ID, "shot.png", screenshot(t, 20, 10))

	// Ada changes the caption: she becomes an editor of the content.
	if _, err := e.svc.UpdateEvidence(ctx, e.all, e.ada, e.own, f.ID, ev.ID, ev.Version, "Login page"); err != nil {
		t.Fatal(err)
	}
	got, err := e.findingsSvc().Get(ctx, e.all, e.own, f.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(got.Editors, func(r findings.Ref) bool { return r.ID == e.ada.UserID }) ||
		!slices.ContainsFunc(got.Editors, func(r findings.Ref) bool { return r.ID == e.pete.UserID }) {
		t.Errorf("editors = %+v", got.Editors)
	}

	if _, err := e.findingsSvc().ChangeStatus(ctx, e.peteSc, e.pete, e.own, f.ID, got.Version,
		findings.StatusInput{Action: string(findings.ActionFinalize)}); err != nil {
		t.Fatal(err)
	}
	before := e.blobs(t)
	usage, err := e.svc.Storage(ctx, e.all, e.own)
	if err != nil {
		t.Fatal(err)
	}
	data := screenshot(t, 8, 8)
	_, err = e.svc.UploadEvidence(ctx, e.peteSc, e.pete, e.own, f.ID, "more.png", int64(len(data)), bytes.NewReader(data))
	if !errors.Is(err, attachments.ErrFindingLocked) {
		t.Fatalf("upload to a final finding = %v", err)
	}
	after, err := e.svc.Storage(ctx, e.all, e.own)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(before, e.blobs(t)) || after.Used != usage.Used || e.reservations(t) != 0 {
		t.Errorf("a refused upload left something behind: blobs %d → %d, used %d → %d", len(before), len(e.blobs(t)), usage.Used, after.Used)
	}
	cur, err := e.svc.ListEvidence(ctx, e.peteSc, e.own, f.ID)
	if err != nil || len(cur) != 1 {
		t.Fatalf("list = %v, %v", cur, err)
	}
	if _, err := e.svc.UpdateEvidence(ctx, e.peteSc, e.pete, e.own, f.ID, ev.ID, cur[0].Version, "x"); !errors.Is(err, attachments.ErrFindingLocked) {
		t.Errorf("caption = %v", err)
	}
	if _, err := e.svc.ReorderEvidence(ctx, e.peteSc, e.pete, e.own, f.ID, []id.ID{ev.ID}); !errors.Is(err, attachments.ErrFindingLocked) {
		t.Errorf("reorder = %v", err)
	}
	if err := e.svc.DeleteEvidence(ctx, e.peteSc, e.pete, e.own, f.ID, ev.ID, cur[0].Version); !errors.Is(err, attachments.ErrFindingLocked) {
		t.Errorf("delete = %v", err)
	}
	d, err := e.svc.OpenEvidence(ctx, e.peteSc, e.pete, e.own, f.ID, ev.ID, false)
	if err != nil {
		t.Fatalf("download of final evidence = %v", err)
	}
	_ = readAll(t, d)
}
