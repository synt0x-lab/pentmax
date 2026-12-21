package main

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestFilter(t *testing.T) {
	t.Parallel()
	const in = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[
		{"ruleId":"open"},
		{"ruleId":"empty","suppressions":[]},
		{"ruleId":"nosem","suppressions":[{"kind":"inSource"}]},
		{"ruleId":"accepted","suppressions":[{"kind":"external","status":"accepted"}]},
		{"ruleId":"review","suppressions":[{"kind":"external","status":"underReview"}]},
		{"ruleId":"rejected","suppressions":[{"kind":"inSource"},{"kind":"external","status":"rejected"}]}]}]}`
	out, kept, dropped, err := filter([]byte(in))
	if err != nil || kept != 4 || dropped != 2 {
		t.Fatalf("filter = %d kept, %d dropped, %v", kept, dropped, err)
	}
	var report struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool    json.RawMessage `json:"tool"`
			Results []struct {
				RuleID string `json:"ruleId"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(out, &report); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, r := range report.Runs[0].Results {
		ids = append(ids, r.RuleID)
	}
	if want := []string{"open", "empty", "review", "rejected"}; !slices.Equal(ids, want) {
		t.Errorf("results = %v, want %v", ids, want)
	}
	if report.Version != "2.1.0" || string(report.Runs[0].Tool) != `{"driver":{"name":"x"}}` {
		t.Errorf("the rest of the report changed: %s", out)
	}
}

// TestFilterEmptyResults: a run whose findings are all suppressed keeps an
// empty list, which closes the alerts of earlier uploads.
func TestFilterEmptyResults(t *testing.T) {
	t.Parallel()
	out, _, _, err := filter([]byte(`{"runs":[{"results":[{"suppressions":[{"kind":"inSource"}]}]}]}`))
	if err != nil || string(out) != `{"runs":[{"results":[]}]}` {
		t.Errorf("filter = %s, %v", out, err)
	}
}

func TestFilterRefusesOtherInput(t *testing.T) {
	t.Parallel()
	for _, in := range []string{"", "[]", "{}", `{"runs":[]}`, `{"runs":[{}]}`, `{"runs":[{"results":["x"]}]}`} {
		if _, _, _, err := filter([]byte(in)); err == nil {
			t.Errorf("filter(%q) accepted", in)
		}
	}
}
