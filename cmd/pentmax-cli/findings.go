package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/synt0x-lab/pentmax/internal/api/internalclient"
)

// optString is a string flag that knows whether it was given, so that an
// empty value ("-cvss ”") can clear a field.
type optString struct {
	set   bool
	value string
}

func (o *optString) String() string { return o.value }

func (o *optString) Set(v string) error {
	o.set, o.value = true, v
	return nil
}

// list is a repeatable flag.
type list []string

func (l *list) String() string { return strings.Join(*l, ",") }

func (l *list) Set(v string) error {
	*l = append(*l, v)
	return nil
}

// findingFlags are the flags of findings create and update.
type findingFlags struct {
	from                                            string
	title, severity, cvss, severityReason, cwe      optString
	description, impact, recommendation, references optString
	acknowledge                                     list
	reason                                          optString
	cweNumber                                       int                         // -cwe, after prepare
	version                                         *int                        // update only
	input                                           internalclient.FindingInput // -from, after prepare
	fromGiven                                       bool
}

func newFindingFlags(fs *flag.FlagSet) *findingFlags {
	f := &findingFlags{}
	fs.StringVar(&f.from, "from", "", "")
	fs.Var(&f.title, "title", "")
	fs.Var(&f.severity, "severity", "")
	fs.Var(&f.cvss, "cvss", "")
	fs.Var(&f.severityReason, "severity-reason", "")
	fs.Var(&f.cwe, "cwe", "")
	fs.Var(&f.description, "description", "")
	fs.Var(&f.impact, "impact", "")
	fs.Var(&f.recommendation, "recommendation", "")
	fs.Var(&f.references, "references", "")
	fs.Var(&f.acknowledge, "acknowledge", "")
	fs.Var(&f.reason, "reason", "")
	return f
}

// registerVersion adds the -version flag of findings update.
func (f *findingFlags) registerVersion(fs *flag.FlagSet) *findingFlags {
	f.version = new(int)
	fs.IntVar(f.version, "version", 0, "")
	return f
}

// prepare reads -from and the @file values, before any request.
func (f *findingFlags) prepare(c *cli) error {
	if f.version != nil && *f.version < 1 {
		return errors.New("-version is required: the version of the finding you looked at (findings get)")
	}
	if f.from != "" {
		var r io.Reader
		if f.from == "-" {
			r = c.stdin
		} else {
			file, err := os.Open(f.from)
			if err != nil {
				return fmt.Errorf("-from: %w", err)
			}
			defer func() { _ = file.Close() }()
			r = file
		}
		b, err := io.ReadAll(io.LimitReader(r, maxTextFile+1))
		if err != nil {
			return fmt.Errorf("-from: %w", err)
		}
		if len(b) > maxTextFile {
			return errors.New("-from: larger than 1 MiB")
		}
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&f.input); err != nil {
			return fmt.Errorf("-from: not a finding (FindingInput JSON): %w", err)
		}
		if dec.More() {
			return errors.New("-from: more than one JSON value")
		}
		f.fromGiven = true
	}
	for _, o := range []*optString{
		&f.title, &f.severity, &f.cvss, &f.severityReason,
		&f.description, &f.impact, &f.recommendation, &f.references, &f.reason,
	} {
		if err := readAt(o); err != nil {
			return err
		}
	}
	if f.cwe.set {
		n, err := parseCWE(f.cwe.value)
		if err != nil {
			return err
		}
		f.cweNumber = n
	}
	if len(f.acknowledge) > 0 && !f.reason.set && (f.input.Reason == nil || *f.input.Reason == "") {
		return errors.New("-acknowledge needs a -reason")
	}
	c.finding = f
	return nil
}

// parseCWE reads "79" or "CWE-79"; an empty value is 0, none. The server
// knows which numbers exist.
func parseCWE(s string) (int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	digits := s
	if len(s) > 4 && strings.EqualFold(s[:4], "CWE-") {
		digits = s[4:]
	}
	n, err := strconv.ParseUint(digits, 10, 31)
	if err != nil {
		return 0, fmt.Errorf("-cwe: %q is not a CWE number (79 or CWE-79)", s)
	}
	return int(n), nil
}

// readAt replaces a value "@path" with the content of the file; "@@"
// starts a value with a literal "@".
func readAt(o *optString) error {
	switch {
	case !o.set || !strings.HasPrefix(o.value, "@"):
		return nil
	case strings.HasPrefix(o.value, "@@"):
		o.value = o.value[1:]
		return nil
	}
	path := o.value[1:]
	file, err := os.Open(path) //nolint:gosec // G304: the user names the file.
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	b, err := io.ReadAll(io.LimitReader(file, maxTextFile+1))
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if len(b) > maxTextFile {
		return fmt.Errorf("%s: larger than 1 MiB", path)
	}
	o.value = string(b)
	return nil
}

// apply puts -from and then the flags over in.
func (f *findingFlags) apply(in *internalclient.FindingInput) {
	if f.fromGiven {
		merge(in, f.input)
	}
	set := func(o optString, dst **string) {
		if o.set {
			v := o.value
			*dst = &v
		}
	}
	if f.title.set {
		in.Title = f.title.value
	}
	if f.severity.set {
		if f.severity.value == "" {
			in.Severity = nil
		} else {
			s := internalclient.Severity(strings.ToLower(f.severity.value))
			in.Severity = &s
		}
	}
	set(f.cvss, &in.Cvss)
	set(f.severityReason, &in.SeverityReason)
	if f.cwe.set {
		n := f.cweNumber
		in.Cwe = &n
	}
	set(f.description, &in.Description)
	set(f.impact, &in.Impact)
	set(f.recommendation, &in.Recommendation)
	set(f.references, &in.References)
	set(f.reason, &in.Reason)
	if len(f.acknowledge) > 0 {
		ack := append([]string(nil), f.acknowledge...)
		in.Acknowledge = &ack
	}
}

// merge copies the fields present in src over dst.
func merge(dst *internalclient.FindingInput, src internalclient.FindingInput) {
	if src.Title != "" {
		dst.Title = src.Title
	}
	if src.Severity != nil {
		dst.Severity = src.Severity
	}
	for _, p := range []struct{ dst, src **string }{
		{&dst.Cvss, &src.Cvss},
		{&dst.SeverityReason, &src.SeverityReason},
		{&dst.Description, &src.Description},
		{&dst.Impact, &src.Impact},
		{&dst.Recommendation, &src.Recommendation},
		{&dst.References, &src.References},
		{&dst.Reason, &src.Reason},
	} {
		if *p.src != nil {
			*p.dst = *p.src
		}
	}
	if src.Cwe != nil {
		dst.Cwe = src.Cwe
	}
	if src.Assets != nil {
		dst.Assets = src.Assets
	}
	if src.Acknowledge != nil {
		dst.Acknowledge = src.Acknowledge
	}
	if src.TranslationNeeded != nil {
		dst.TranslationNeeded = src.TranslationNeeded
	}
}

// fromFinding is the input that saves f unchanged. It leaves out what the
// server keeps when it is absent: the translation mark and the CWE (which
// may be one that the server's list no longer has).
func fromFinding(f *internalclient.Finding) internalclient.FindingInput {
	str := func(s string) *string { return &s }
	in := internalclient.FindingInput{
		Title:          f.Title,
		Description:    str(f.Description),
		Impact:         str(f.Impact),
		Recommendation: str(f.Recommendation),
		References:     str(f.References),
	}
	if f.Cvss != nil {
		in.Cvss = str(f.Cvss.Vector)
	}
	// A severity from the CVSS rating is derived again; a manual one
	// (with a vector: an override, with its reason) is kept.
	if f.SeveritySource == internalclient.SeveritySourceManual {
		s := f.Severity
		in.Severity = &s
		if f.Cvss != nil {
			in.SeverityReason = str(f.SeverityReason)
		}
	}
	assets := make([]internalclient.FindingAssetInput, len(f.Assets))
	for i, a := range f.Assets {
		assets[i] = internalclient.FindingAssetInput{Type: a.Type, Value: a.Value}
		if a.Ports != "" {
			assets[i].Ports = str(a.Ports)
		}
	}
	in.Assets = &assets
	return in
}

func createFinding(ctx context.Context, c *cli, args []string) error {
	v, err := ids(args)
	if err != nil {
		return err
	}
	var in internalclient.FindingInput
	c.finding.apply(&in)
	if in.Title == "" {
		return errors.New("a finding needs a title (-title or -from)")
	}
	ctx, cancel := withTimeout(ctx)
	defer cancel()
	resp, err := c.api.CreateFindingWithResponse(ctx, v[0], in)
	if err := result(resp, err, http.StatusCreated); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(c.out, "%s\tversion %d\t%s\n", resp.JSON201.Id, resp.JSON201.Version, clean(resp.JSON201.Title))
	return nil
}

func updateFinding(ctx context.Context, c *cli, args []string) error {
	v, err := ids(args)
	if err != nil {
		return err
	}
	ctx, cancel := withTimeout(ctx)
	defer cancel()
	got, err := c.api.GetFindingWithResponse(ctx, v[0], v[1])
	if err := result(got, err, http.StatusOK); err != nil {
		return err
	}
	if got.JSON200.Version != *c.finding.version {
		return fmt.Errorf("the finding is at version %d, not %d: someone changed it; look at it again (findings get)",
			got.JSON200.Version, *c.finding.version)
	}
	in := fromFinding(got.JSON200)
	c.finding.apply(&in)
	etag := `"` + strconv.Itoa(*c.finding.version) + `"`
	resp, err := c.api.UpdateFindingWithResponse(ctx, v[0], v[1], &internalclient.UpdateFindingParams{IfMatch: &etag}, in)
	if err := result(resp, err, http.StatusOK); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(c.out, "%s\tversion %d\t%s\n", resp.JSON200.Id, resp.JSON200.Version, clean(resp.JSON200.Title))
	return nil
}
