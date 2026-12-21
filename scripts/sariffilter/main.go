// Command sariffilter removes the suppressed results from a SARIF report, in
// place. Opengrep reports a finding with a nosemgrep comment as a result with
// an in-source suppression; GitHub code scanning ignores that field and opens
// an alert for it. Results without an accepted suppression always stay.
//
// Usage: go run ./scripts/sariffilter FILE
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: sariffilter FILE")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "sariffilter: %v\n", err)
		os.Exit(1)
	}
}

func run(name string) error {
	in, err := os.ReadFile(name) //nolint:gosec // G304: the task names the report.
	if err != nil {
		return err
	}
	out, kept, dropped, err := filter(in)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if err := os.WriteFile(name, out, 0o600); err != nil { //nolint:gosec // G703: the task names the report.
		return err
	}
	fmt.Printf("%s: %d findings, %d suppressed in the source left out\n", name, kept, dropped)
	return nil
}

// filter returns the report without its suppressed results. Everything else
// is passed through unread.
func filter(in []byte) (out []byte, kept, dropped int, err error) {
	var report map[string]json.RawMessage
	if err := json.Unmarshal(in, &report); err != nil {
		return nil, 0, 0, err
	}
	var runs []map[string]json.RawMessage
	if err := json.Unmarshal(report["runs"], &runs); err != nil {
		return nil, 0, 0, fmt.Errorf("runs: %w", err)
	}
	if len(runs) == 0 {
		return nil, 0, 0, errors.New("the report has no runs")
	}
	for _, r := range runs {
		var results []json.RawMessage
		if err := json.Unmarshal(r["results"], &results); err != nil {
			return nil, 0, 0, fmt.Errorf("results: %w", err)
		}
		open := make([]json.RawMessage, 0, len(results)) // never null: [] closes the alerts
		for _, res := range results {
			s, err := suppressed(res)
			if err != nil {
				return nil, 0, 0, err
			}
			if s {
				dropped++
				continue
			}
			open = append(open, res)
		}
		kept += len(open)
		if r["results"], err = json.Marshal(open); err != nil {
			return nil, 0, 0, err
		}
	}
	if report["runs"], err = json.Marshal(runs); err != nil {
		return nil, 0, 0, err
	}
	out, err = json.Marshal(report)
	return out, kept, dropped, err
}

// suppressed follows SARIF 2.1.0, 3.27.23: a result is suppressed if it has
// suppressions and none of them is under review or rejected.
func suppressed(result json.RawMessage) (bool, error) {
	var r struct {
		Suppressions []struct {
			Status string `json:"status"`
		} `json:"suppressions"`
	}
	if err := json.Unmarshal(result, &r); err != nil {
		return false, fmt.Errorf("result: %w", err)
	}
	for _, s := range r.Suppressions {
		if s.Status != "" && s.Status != "accepted" {
			return false, nil
		}
	}
	return len(r.Suppressions) > 0, nil
}
