// Command vulncheck runs govulncheck and applies the reviewed exceptions of
// osv-scanner.toml to its result, so that both scanners share one
// exception list.
//
//	go run ./scripts/vulncheck [-dir DIR] [-config osv-scanner.toml] -- govulncheck -format json ./...
//
// Everything after "--" is the govulncheck command line; it must produce the
// JSON stream (-format json) at symbol level, the default. The command runs
// in -dir. A vulnerability counts when govulncheck found a call to one of its
// symbols, as in govulncheck's own text output. It is accepted only when its
// ID or one of its aliases (CVE, GHSA) names an [[IgnoredVulns]] entry whose
// ignoreUntil date has not passed; every other one fails the run.
//
// Exit status: 0 when nothing unaccepted is called, 1 when something is, 2
// when the scan or the configuration cannot be read. Every entry of the
// configuration needs an id, an ignoreUntil date and a reason;
// an entry without one is a configuration error. Expired entries that match
// nothing are reported on standard error and do not fail the run.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"
)

// Exception is one [[IgnoredVulns]] entry of osv-scanner.toml.
type Exception struct {
	ID     string
	Until  time.Time // last day on which the entry applies
	Reason string
	Line   int // line of the [[IgnoredVulns]] header, for messages
}

// activeOn reports whether the exception still applies on day.
func (e Exception) activeOn(day time.Time) bool {
	return !day.After(e.Until)
}

// ParseConfig reads the [[IgnoredVulns]] entries of an osv-scanner
// configuration. It understands the subset the file uses: comments, table
// array headers, and key = value pairs whose values are basic strings,
// multi-line basic strings or local dates. Other tables are skipped.
func ParseConfig(r io.Reader) ([]Exception, error) {
	var (
		out     []Exception
		cur     *Exception
		inTable bool
		lineNo  int
	)
	finish := func() error {
		if cur == nil {
			return nil
		}
		switch {
		case cur.ID == "":
			return fmt.Errorf("line %d: entry without id", cur.Line)
		case cur.Until.IsZero():
			return fmt.Errorf("line %d: entry %s without ignoreUntil", cur.Line, cur.ID)
		case strings.TrimSpace(cur.Reason) == "":
			return fmt.Errorf("line %d: entry %s without reason", cur.Line, cur.ID)
		}
		out = append(out, *cur)
		cur = nil
		return nil
	}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			if err := finish(); err != nil {
				return nil, err
			}
			inTable = line == "[[IgnoredVulns]]"
			if inTable {
				cur = &Exception{Line: lineNo}
			}
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("line %d: expected key = value", lineNo)
		}
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		// Read the value even outside [[IgnoredVulns]], so that a
		// multi-line string there is skipped as a whole.
		var str string
		switch {
		case strings.HasPrefix(value, `"""`):
			rest := strings.TrimPrefix(value, `"""`)
			var b strings.Builder
			closed := false
			for {
				if before, _, found := strings.Cut(rest, `"""`); found {
					b.WriteString(before)
					closed = true
					break
				}
				b.WriteString(rest)
				if !sc.Scan() {
					break
				}
				lineNo++
				b.WriteString("\n")
				rest = sc.Text()
			}
			if !closed {
				return nil, fmt.Errorf("line %d: unterminated multi-line string", lineNo)
			}
			str = strings.TrimPrefix(b.String(), "\n")
		case strings.HasPrefix(value, `"`):
			end := strings.LastIndex(value, `"`)
			if end == 0 {
				return nil, fmt.Errorf("line %d: unterminated string", lineNo)
			}
			str = value[1:end]
		default:
			str = value
		}
		if !inTable {
			continue
		}
		switch key {
		case "id":
			cur.ID = str
		case "ignoreUntil":
			day, err := time.Parse(time.DateOnly, str)
			if err != nil {
				return nil, fmt.Errorf("line %d: ignoreUntil %q is not a date (YYYY-MM-DD)", lineNo, str)
			}
			cur.Until = day
		case "reason":
			cur.Reason = str
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if err := finish(); err != nil {
		return nil, err
	}
	return out, nil
}

// Finding is a vulnerability whose symbols are called.
type Finding struct {
	ID       string
	Aliases  []string
	Summary  string
	Module   string // module@version
	Symbol   string // the called vulnerable function
	Fixed    string // first fixed version, empty when there is none
	Accepted *Exception
	Expired  *Exception // an entry that matched but has expired
}

// Names returns the ID and its aliases.
func (f Finding) Names() []string {
	return append([]string{f.ID}, f.Aliases...)
}

type frame struct {
	Module   string `json:"module"`
	Version  string `json:"version"`
	Package  string `json:"package"`
	Function string `json:"function"`
	Receiver string `json:"receiver"`
}

type message struct {
	Config *struct {
		ScanLevel string `json:"scan_level"`
	} `json:"config"`
	OSV *struct {
		ID      string   `json:"id"`
		Aliases []string `json:"aliases"`
		Summary string   `json:"summary"`
	} `json:"osv"`
	Finding *struct {
		OSV          string  `json:"osv"`
		FixedVersion string  `json:"fixed_version"`
		Trace        []frame `json:"trace"`
	} `json:"finding"`
}

// ParseScan reads govulncheck's JSON stream and returns the vulnerabilities
// with a called symbol, in ID order.
func ParseScan(r io.Reader) ([]Finding, error) {
	dec := json.NewDecoder(r)
	var (
		sawConfig bool
		osvs      = map[string]Finding{}
		called    = map[string]Finding{}
	)
	for {
		var m message
		if err := dec.Decode(&m); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return nil, fmt.Errorf("reading govulncheck output: %w", err)
		}
		switch {
		case m.Config != nil:
			sawConfig = true
			if m.Config.ScanLevel != "symbol" {
				return nil, fmt.Errorf("govulncheck scan level %q: need symbol (the default)", m.Config.ScanLevel)
			}
		case m.OSV != nil:
			osvs[m.OSV.ID] = Finding{ID: m.OSV.ID, Aliases: m.OSV.Aliases, Summary: m.OSV.Summary}
		case m.Finding != nil:
			tr := m.Finding.Trace
			if len(tr) == 0 || tr[0].Function == "" {
				continue // module or package level: not called
			}
			if _, ok := called[m.Finding.OSV]; ok {
				continue
			}
			sym := tr[0].Package + "." + tr[0].Function
			if tr[0].Receiver != "" {
				sym = tr[0].Package + "." + strings.TrimPrefix(tr[0].Receiver, "*") + "." + tr[0].Function
			}
			called[m.Finding.OSV] = Finding{
				ID:     m.Finding.OSV,
				Module: tr[0].Module + "@" + tr[0].Version,
				Symbol: sym,
				Fixed:  m.Finding.FixedVersion,
			}
		}
	}
	if !sawConfig {
		return nil, errors.New("govulncheck output has no config message: was -format json given?")
	}
	out := make([]Finding, 0, len(called))
	for id, f := range called {
		if o, ok := osvs[id]; ok {
			f.Aliases, f.Summary = o.Aliases, o.Summary
		}
		out = append(out, f)
	}
	slices.SortFunc(out, func(a, b Finding) int { return strings.Compare(a.ID, b.ID) })
	return out, nil
}

// Apply marks the findings that an active exception accepts and returns the
// expired entries that match no finding.
func Apply(findings []Finding, exceptions []Exception, today time.Time) []Exception {
	matched := map[int]bool{}
	for i := range findings {
		names := findings[i].Names()
		for j := range exceptions {
			if !slices.Contains(names, exceptions[j].ID) {
				continue
			}
			matched[j] = true
			if exceptions[j].activeOn(today) {
				findings[i].Accepted = &exceptions[j]
				break
			}
			findings[i].Expired = &exceptions[j]
		}
	}
	var stale []Exception
	for j, e := range exceptions {
		if !matched[j] && !e.activeOn(today) {
			stale = append(stale, e)
		}
	}
	return stale
}

func firstLine(s string) string {
	line, _, _ := strings.Cut(strings.TrimSpace(s), "\n")
	return line
}

// Report writes the result and returns the number of unaccepted findings.
func Report(w io.Writer, findings []Finding) int {
	failed := 0
	for _, f := range findings {
		if f.Accepted != nil {
			_, _ = fmt.Fprintf(w, "accepted  %s (%s) in %s, calls %s: exception %s until %s: %s\n",
				f.ID, strings.Join(f.Aliases, ", "), f.Module, f.Symbol,
				f.Accepted.ID, f.Accepted.Until.Format(time.DateOnly), firstLine(f.Accepted.Reason))
			continue
		}
		failed++
		fixed := f.Fixed
		if fixed == "" {
			fixed = "no fixed version"
		}
		_, _ = fmt.Fprintf(w, "VULNERABLE %s (%s) in %s, calls %s (%s): %s\n",
			f.ID, strings.Join(f.Aliases, ", "), f.Module, f.Symbol, fixed, f.Summary)
		if f.Expired != nil {
			_, _ = fmt.Fprintf(w, "           exception %s expired on %s: review it again\n",
				f.Expired.ID, f.Expired.Until.Format(time.DateOnly))
		}
	}
	if failed == 0 {
		_, _ = fmt.Fprintf(w, "vulncheck: %d called vulnerabilities, all accepted by reviewed exceptions\n", len(findings))
	} else {
		_, _ = fmt.Fprintf(w, "vulncheck: %d called vulnerabilities without a valid exception\n", failed)
	}
	return failed
}

// errVulnerable is returned when unaccepted vulnerabilities are called.
var errVulnerable = errors.New("vulnerable")

func run(ctx context.Context, args []string, stdout, stderr io.Writer, today time.Time) error {
	fs := flag.NewFlagSet("vulncheck", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", ".", "directory to run the govulncheck command in")
	config := fs.String("config", "osv-scanner.toml", "osv-scanner configuration with the exceptions")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cmdline := fs.Args()
	if len(cmdline) == 0 {
		return errors.New("usage: vulncheck [-dir DIR] [-config FILE] -- govulncheck -format json ./...: no command given")
	}
	f, err := os.Open(*config)
	if err != nil {
		return err
	}
	exceptions, err := ParseConfig(f)
	_ = f.Close()
	if err != nil {
		return fmt.Errorf("%s: %w", *config, err)
	}

	cmd := exec.CommandContext(ctx, cmdline[0], cmdline[1:]...) //nolint:gosec // G204: the command line of the Taskfile
	cmd.Dir = *dir
	cmd.Stderr = stderr
	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("govulncheck: %w", err)
	}
	findings, err := ParseScan(bytes.NewReader(out))
	if err != nil {
		return err
	}
	for _, e := range Apply(findings, exceptions, today) {
		_, _ = fmt.Fprintf(stderr, "vulncheck: note: exception %s expired on %s and matches nothing here; remove it if no scanner needs it\n",
			e.ID, e.Until.Format(time.DateOnly))
	}
	if Report(stdout, findings) > 0 {
		return errVulnerable
	}
	return nil
}

func main() {
	err := run(context.Background(), os.Args[1:], os.Stdout, os.Stderr, time.Now().UTC().Truncate(24*time.Hour))
	switch {
	case err == nil:
	case errors.Is(err, errVulnerable):
		os.Exit(1)
	case errors.Is(err, flag.ErrHelp):
		os.Exit(2)
	default:
		fmt.Fprintln(os.Stderr, "vulncheck:", err)
		os.Exit(2)
	}
}
