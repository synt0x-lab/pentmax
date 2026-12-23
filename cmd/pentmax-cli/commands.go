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
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"

	"github.com/synt0x-lab/pentmax/internal/api/internalclient"
	"github.com/synt0x-lab/pentmax/internal/buildinfo"
	"github.com/synt0x-lab/pentmax/internal/id"
)

// Exit codes.
const (
	exitOK    = 0
	exitError = 1
	exitUsage = 2
)

// uploadTimeout bounds one evidence upload (the server's uploads.timeout
// defaults to the same).
const uploadTimeout = 15 * time.Minute

// maxTextFile bounds a Markdown field read from a file (@file) and a JSON
// finding (-from); the server allows 30,000 characters per field.
const maxTextFile = 1 << 20

const usageText = `pentmax-cli - command-line client of pentmax

Usage:
  pentmax-cli [global flags] <command> [arguments and flags]

Commands:
  engagements list                              list your engagements
  engagements get <engagement>                  show an engagement (JSON)
  scope list <engagement>                       list the scope items
  findings list <engagement>                    list the findings
  findings get <engagement> <finding>           show a finding (JSON)
  findings create <engagement> [finding flags]  create a draft finding        (write token)
  findings update <engagement> <finding> -version N [finding flags]
                                                change a draft finding        (write token)
  findings export <engagement> [-drafts] [-output FILE]
                                                export the final findings as SARIF 2.1.0
  evidence list <engagement> <finding>          list the evidence of a finding
  evidence upload <engagement> <finding> <file>...
                                                upload files as evidence      (write token)
  version                                       print the version

Finding flags (a value @path reads the file):
  -from FILE           a FindingInput JSON object ("-" for standard input);
                       the flags below override its fields
  -title, -severity, -cvss, -severity-reason, -cwe,
  -description, -impact, -recommendation, -references
  -acknowledge CODE    acknowledge a scope warning (repeatable), with -reason
  -reason TEXT         why the warnings are acknowledged

findings export writes to standard output, or to FILE (readable by you
only); -drafts adds findings that are not final. The file holds client data.

findings update starts from the finding as it is and changes only what
the flags and -from name; -version must be the version you looked at
(findings get), so that nobody's change is overwritten.

Global flags:
  -url URL             the pentmax origin (default $PENTMAX_URL); https,
                       or http for localhost only
  -token-file FILE     read the API token from FILE (default
                       $PENTMAX_TOKEN_FILE, else $PENTMAX_TOKEN)
  -ca-file FILE        trust these PEM certificates (default $PENTMAX_CA_FILE)
  -json                print lists as JSON

The token is never accepted as a flag value: command lines end up in shell
histories and process lists. Create tokens on your Security page.
`

// cli is one invocation.
type cli struct {
	api    *internalclient.ClientWithResponses
	stdin  io.Reader
	out    io.Writer
	errOut io.Writer
	json   bool
	// finding holds the prepared flags of findings create and update.
	finding *findingFlags
	// export holds the flags of findings export.
	export *exportFlags
}

type command struct {
	// args are the positional arguments' names; variadic: the last repeats.
	args     []string
	variadic bool
	// flags adds the command's flags; nil for none.
	flags func(*flag.FlagSet) func(*cli) error
	run   func(ctx context.Context, c *cli, args []string) error
}

var commands = map[string]command{
	"engagements list": {run: listEngagements},
	"engagements get":  {args: []string{"engagement"}, run: getEngagement},
	"scope list":       {args: []string{"engagement"}, run: listScope},
	"findings list":    {args: []string{"engagement"}, run: listFindings},
	"findings get":     {args: []string{"engagement", "finding"}, run: getFinding},
	"findings export":  {args: []string{"engagement"}, flags: newExportFlags, run: exportFindings},
	"evidence list":    {args: []string{"engagement", "finding"}, run: listEvidence},
	"evidence upload":  {args: []string{"engagement", "finding", "file"}, variadic: true, run: uploadEvidence},
	// findings create and update are added in init (they share flags).
}

func run(ctx context.Context, args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	global := flag.NewFlagSet("pentmax-cli", flag.ContinueOnError)
	global.SetOutput(io.Discard)
	baseURL := global.String("url", "", "")
	tokenFile := global.String("token-file", "", "")
	caFile := global.String("ca-file", "", "")
	asJSON := global.Bool("json", false, "")
	if err := global.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			_, _ = io.WriteString(stdout, usageText)
			return exitOK
		}
		_, _ = fmt.Fprintf(stderr, "pentmax-cli: %v\n\n%s", err, usageText)
		return exitUsage
	}
	rest := global.Args()
	switch {
	case len(rest) == 0:
		_, _ = io.WriteString(stderr, usageText)
		return exitUsage
	case rest[0] == "help":
		_, _ = io.WriteString(stdout, usageText)
		return exitOK
	case rest[0] == "version":
		_, _ = fmt.Fprintf(stdout, "pentmax-cli %s\n", buildinfo.Get())
		return exitOK
	}
	if len(rest) < 2 {
		_, _ = fmt.Fprintf(stderr, "pentmax-cli: %q needs a subcommand\n\n%s", rest[0], usageText)
		return exitUsage
	}
	name := rest[0] + " " + rest[1]
	cmd, ok := commands[name]
	if !ok {
		_, _ = fmt.Fprintf(stderr, "pentmax-cli: unknown command %q\n\n%s", name, usageText)
		return exitUsage
	}

	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var prepare func(*cli) error
	if cmd.flags != nil {
		prepare = cmd.flags(fs)
	}
	positional, err := parseInterleaved(fs, rest[2:])
	if err == nil {
		err = checkArgs(cmd, positional)
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "pentmax-cli %s: %v\n\n%s", name, err, usageText)
		return exitUsage
	}

	s := settings{caFile: *caFile}
	if *baseURL == "" {
		*baseURL = getenv(envURL)
	}
	if s.caFile == "" {
		s.caFile = getenv(envCAFile)
	}
	warn := func(msg string) { _, _ = fmt.Fprintln(stderr, msg) }
	if s.baseURL, err = parseBaseURL(*baseURL); err == nil {
		s.token, err = loadToken(getenv, *tokenFile, warn)
	}
	var api *internalclient.ClientWithResponses
	if err == nil {
		api, err = newClient(s)
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "pentmax-cli: %v\n", err)
		return exitUsage
	}

	c := &cli{api: api, stdin: stdin, out: stdout, errOut: stderr, json: *asJSON}
	if prepare != nil {
		if err := prepare(c); err != nil {
			_, _ = fmt.Fprintf(stderr, "pentmax-cli %s: %v\n", name, err)
			return exitUsage
		}
	}
	if err := cmd.run(ctx, c, positional); err != nil {
		_, _ = fmt.Fprintf(stderr, "pentmax-cli %s: %v\n", name, err)
		return exitError
	}
	return exitOK
}

// parseInterleaved parses flags before, between and after positional
// arguments ("findings create <id> -title x").
func parseInterleaved(fs *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			return positional, nil
		}
		positional = append(positional, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

func checkArgs(cmd command, got []string) error {
	n := len(cmd.args)
	if len(got) == n || (cmd.variadic && len(got) > n) {
		return nil
	}
	names := make([]string, n)
	for i, a := range cmd.args {
		names[i] = "<" + a + ">"
	}
	if cmd.variadic {
		names[n-1] += "..."
	}
	return fmt.Errorf("want %s", strings.Join(names, " "))
}

// ids parses the positional identifiers.
func ids(args []string) ([]id.ID, error) {
	out := make([]id.ID, len(args))
	for i, a := range args {
		v, err := id.Parse(a)
		if err != nil {
			return nil, fmt.Errorf("%q is not an identifier", a)
		}
		out[i] = v
	}
	return out, nil
}

func withTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, requestTimeout)
}

func listEngagements(ctx context.Context, c *cli, _ []string) error {
	ctx, cancel := withTimeout(ctx)
	defer cancel()
	resp, err := c.api.ListEngagementsWithResponse(ctx)
	if err := result(resp, err, http.StatusOK); err != nil {
		return err
	}
	if c.json {
		return c.printJSON(resp.Body)
	}
	return c.table([]string{"ID", "STATE", "CLIENT", "NAME"}, func(row func(...string)) {
		for _, e := range resp.JSON200.Engagements {
			row(e.Id.String(), string(e.State), e.Client.Name, e.Name)
		}
	})
}

func getEngagement(ctx context.Context, c *cli, args []string) error {
	v, err := ids(args)
	if err != nil {
		return err
	}
	ctx, cancel := withTimeout(ctx)
	defer cancel()
	resp, err := c.api.GetEngagementWithResponse(ctx, v[0])
	if err := result(resp, err, http.StatusOK); err != nil {
		return err
	}
	return c.printJSON(resp.Body)
}

func listScope(ctx context.Context, c *cli, args []string) error {
	v, err := ids(args)
	if err != nil {
		return err
	}
	ctx, cancel := withTimeout(ctx)
	defer cancel()
	resp, err := c.api.ListScopeItemsWithResponse(ctx, v[0])
	if err := result(resp, err, http.StatusOK); err != nil {
		return err
	}
	if c.json {
		return c.printJSON(resp.Body)
	}
	return c.table([]string{"ID", "SCOPE", "TYPE", "VALUE", "PORTS"}, func(row func(...string)) {
		for _, s := range resp.JSON200.Items {
			in := "out"
			if s.InScope {
				in = "in"
			}
			row(s.Id.String(), in, string(s.Type), s.Value, s.Ports)
		}
	})
}

func listFindings(ctx context.Context, c *cli, args []string) error {
	v, err := ids(args)
	if err != nil {
		return err
	}
	ctx, cancel := withTimeout(ctx)
	defer cancel()
	resp, err := c.api.ListFindingsWithResponse(ctx, v[0])
	if err := result(resp, err, http.StatusOK); err != nil {
		return err
	}
	if c.json {
		return c.printJSON(resp.Body)
	}
	return c.table([]string{"ID", "STATUS", "SEVERITY", "CVSS", "VERSION", "TITLE"}, func(row func(...string)) {
		for _, f := range resp.JSON200.Items {
			score := "-"
			if f.Cvss != nil {
				score = strconv.FormatFloat(float64(f.Cvss.Score), 'f', 1, 32)
			}
			row(f.Id.String(), string(f.Status), string(f.Severity), score, strconv.Itoa(f.Version), f.Title)
		}
	})
}

func getFinding(ctx context.Context, c *cli, args []string) error {
	v, err := ids(args)
	if err != nil {
		return err
	}
	ctx, cancel := withTimeout(ctx)
	defer cancel()
	resp, err := c.api.GetFindingWithResponse(ctx, v[0], v[1])
	if err := result(resp, err, http.StatusOK); err != nil {
		return err
	}
	return c.printJSON(resp.Body)
}

func listEvidence(ctx context.Context, c *cli, args []string) error {
	v, err := ids(args)
	if err != nil {
		return err
	}
	ctx, cancel := withTimeout(ctx)
	defer cancel()
	resp, err := c.api.ListEvidenceWithResponse(ctx, v[0], v[1])
	if err := result(resp, err, http.StatusOK); err != nil {
		return err
	}
	if c.json {
		return c.printJSON(resp.Body)
	}
	return c.table([]string{"REFERENCE", "ID", "SIZE", "TYPE", "FILENAME"}, func(row func(...string)) {
		for _, e := range resp.JSON200.Items {
			row("evidence:"+strconv.Itoa(e.Number), e.Id.String(), strconv.FormatInt(e.Size, 10), e.ContentType, e.Filename)
		}
	})
}

// uploadEvidence uploads each file in turn; it stops at the first failure
// (uploads are all or nothing per file).
func uploadEvidence(ctx context.Context, c *cli, args []string) error {
	v, err := ids(args[:2])
	if err != nil {
		return err
	}
	for _, path := range args[2:] {
		ev, err := c.upload(ctx, v[0], v[1], path)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		_, _ = fmt.Fprintf(c.out, "evidence:%d\t%s\t%s\n", ev.Number, ev.Id, clean(ev.Filename))
	}
	return nil
}

func (c *cli) upload(ctx context.Context, eid, fid id.ID, path string) (*internalclient.Evidence, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the user names the file to upload.
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	ctx, cancel := context.WithTimeout(ctx, uploadTimeout)
	defer cancel()
	size := info.Size()
	resp, err := c.api.UploadEvidenceWithBodyWithResponse(ctx, eid, fid,
		&internalclient.UploadEvidenceParams{Filename: filepath.Base(path)}, "application/octet-stream", f,
		func(_ context.Context, req *http.Request) error {
			// The server needs the length up front (411 without it).
			req.ContentLength = size
			return nil
		})
	if err := result(resp, err, http.StatusCreated); err != nil {
		return nil, err
	}
	return resp.JSON201, nil
}

// apiResponse is what every generated response has.
type apiResponse interface{ StatusCode() int }

// result turns a response that is not the expected status into an error
// with the server's explanation.
func result(resp apiResponse, err error, want int) error {
	if err != nil {
		return fmt.Errorf("request failed: %w", err)
	}
	if resp.StatusCode() == want {
		return nil
	}
	return problemError(resp.StatusCode(), bodyOf(resp))
}

// problemError explains a problem response. Its texts come from the server
// and are shown without control characters.
func problemError(status int, body []byte) error {
	var p internalclient.Problem
	_ = json.Unmarshal(body, &p)
	msg := strconv.Itoa(status) + " " + http.StatusText(status)
	if p.Detail != nil && *p.Detail != "" {
		msg += ": " + clean(*p.Detail)
	}
	if p.Code != nil {
		msg += " (" + clean(*p.Code)
		if p.Field != nil {
			msg += ", field " + clean(*p.Field)
			if p.Reason != nil {
				msg += ": " + clean(*p.Reason)
			}
		}
		msg += ")"
	}
	if p.Warnings != nil && len(*p.Warnings) > 0 {
		warnings := make([]string, len(*p.Warnings))
		for i, w := range *p.Warnings {
			warnings[i] = clean(w)
		}
		msg += "\n  warnings: " + strings.Join(warnings, ", ") +
			"\n  to save anyway, repeat with -acknowledge for each warning and a -reason"
	}
	switch status {
	case http.StatusUnauthorized:
		msg += "\n  the token is invalid, expired or revoked"
	case http.StatusNotFound:
		msg += "\n  no such object, or not available to this token (a write needs a write token)"
	}
	return errors.New(msg)
}

// bodyOf reads the Body field that every generated response struct has.
func bodyOf(resp apiResponse) []byte {
	v := reflect.ValueOf(resp)
	if v.Kind() == reflect.Pointer {
		v = v.Elem()
	}
	if f := v.FieldByName("Body"); f.IsValid() && f.Kind() == reflect.Slice {
		return f.Bytes()
	}
	return nil
}

func (c *cli) printJSON(body []byte) error {
	var buf bytes.Buffer
	if err := json.Indent(&buf, body, "", "  "); err != nil {
		return fmt.Errorf("the server's response is not JSON: %w", err)
	}
	buf.WriteByte('\n')
	_, err := c.out.Write(buf.Bytes())
	return err
}

// table writes rows as aligned columns. Cell texts come from other users
// (finding titles, file names) and lose their control and formatting
// characters, so that nothing in them can drive the terminal.
func (c *cli) table(header []string, rows func(row func(...string))) error {
	tw := tabwriter.NewWriter(c.out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, strings.Join(header, "\t"))
	rows(func(cells ...string) {
		for i := range cells {
			cells[i] = clean(cells[i])
		}
		_, _ = fmt.Fprintln(tw, strings.Join(cells, "\t"))
	})
	return tw.Flush()
}

// clean replaces control and formatting characters (escape sequences,
// bidirectional overrides, tabs, line breaks) with U+FFFD.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return '�'
		}
		return r
	}, s)
}

func init() {
	commands["findings create"] = command{
		args:  []string{"engagement"},
		flags: func(fs *flag.FlagSet) func(*cli) error { return newFindingFlags(fs).prepare },
		run:   createFinding,
	}
	commands["findings update"] = command{
		args:  []string{"engagement", "finding"},
		flags: func(fs *flag.FlagSet) func(*cli) error { return newFindingFlags(fs).registerVersion(fs).prepare },
		run:   updateFinding,
	}
}
