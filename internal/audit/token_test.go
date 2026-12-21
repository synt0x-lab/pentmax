package audit

import (
	"context"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/id"
)

func TestWithTokenSource(t *testing.T) {
	t.Parallel()

	tid, err := id.Parse("01900000-0000-7000-8000-0000000000bb")
	if err != nil {
		t.Fatal(err)
	}
	details := map[string]string{"finding_id": "x"}
	e := Event{Action: ActionTokenCreate, Outcome: OutcomeSuccess, Details: details}

	// Without a token nothing changes.
	if got := withTokenSource(context.Background(), e); got.Source != "" || len(got.Details) != 1 {
		t.Errorf("without a token: %+v", got)
	}

	ctx := WithToken(context.Background(), tid)
	for _, source := range []string{"", SourceHTTP} {
		e.Source = source
		got := withTokenSource(ctx, e)
		if got.Source != SourceToken || got.Details[DetailTokenID] != tid.String() || got.Details["finding_id"] != "x" {
			t.Errorf("source %q: %+v", source, got)
		}
	}
	if len(details) != 1 {
		t.Errorf("the caller's details were changed: %v", details)
	}
	// A job or the CLI keeps its source, even in a token request's context.
	for _, source := range []string{SourceJob, SourceCLI} {
		e.Source = source
		if got := withTokenSource(ctx, e); got.Source != source || got.Details[DetailTokenID] != "" {
			t.Errorf("source %q rewritten: %+v", source, got)
		}
	}
	// The rewritten event passes validation.
	e.Source = ""
	if _, err := newRecord(withTokenSource(ctx, e), time.Date(2026, 11, 27, 9, 0, 0, 0, time.UTC), ""); err != nil {
		t.Errorf("token event rejected: %v", err)
	}
}
