package attachments

import (
	"testing"

	"github.com/synt0x-lab/pentmax/internal/findings"
)

// TestFindingDraftMatchesFindings: the evidence lock compares the stored
// status with its own constant (attachments does not import findings); it
// must be the findings package's draft.
func TestFindingDraftMatchesFindings(t *testing.T) {
	t.Parallel()
	if findingDraft != string(findings.StatusDraft) {
		t.Fatalf("findingDraft = %q, findings.StatusDraft = %q", findingDraft, findings.StatusDraft)
	}
}
