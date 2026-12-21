package findings

import (
	"errors"
	"testing"
)

// TestPlan covers every action from every status in both review modes: the
// review table, and nothing else.
func TestPlan(t *testing.T) {
	t.Parallel()
	type key struct {
		action Action
		from   Status
		review bool
	}
	allowed := map[key]statusChange{
		{ActionFinalize, StatusDraft, false}:    {to: StatusFinal, finalize: true, checks: true},
		{ActionFinalize, StatusInReview, false}: {to: StatusFinal, finalize: true, keepSubmitted: true, checks: true},
		{ActionSubmit, StatusDraft, true}:       {to: StatusInReview, submitted: true},
		{ActionApprove, StatusInReview, true}:   {to: StatusFinal, finalize: true, keepSubmitted: true, approved: true, checks: true},
		{ActionReturn, StatusInReview, false}:   {to: StatusDraft},
		{ActionReturn, StatusInReview, true}:    {to: StatusDraft},
		{ActionReopen, StatusFinal, false}:      {to: StatusDraft},
		{ActionReopen, StatusFinal, true}:       {to: StatusDraft},
	}
	for _, action := range Actions {
		for _, from := range []Status{StatusDraft, StatusInReview, StatusFinal} {
			for _, review := range []bool{false, true} {
				got, err := plan(action, from, review)
				want, ok := allowed[key{action, from, review}]
				switch {
				case ok && (err != nil || got != want):
					t.Errorf("%s from %s (review %v) = %+v, %v; want %+v", action, from, review, got, err, want)
				case !ok && !errors.Is(err, ErrInvalidStatusChange):
					t.Errorf("%s from %s (review %v) = %+v, %v; want ErrInvalidStatusChange", action, from, review, got, err)
				}
			}
		}
	}
}

// TestNoSelfFinalizationWithReview: with review required, no action leads
// from a draft straight to final, and only an approval reaches final.
func TestNoSelfFinalizationWithReview(t *testing.T) {
	t.Parallel()
	for _, action := range Actions {
		for _, from := range []Status{StatusDraft, StatusInReview} {
			ch, err := plan(action, from, true)
			if err == nil && ch.to == StatusFinal && (action != ActionApprove || from != StatusInReview) {
				t.Errorf("%s from %s reaches final with review required", action, from)
			}
		}
	}
}
