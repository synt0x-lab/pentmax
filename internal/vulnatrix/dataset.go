package vulnatrix

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"strconv"
	"strings"

	"github.com/synt0x-lab/pentmax/internal/cvss"
	"github.com/synt0x-lab/pentmax/internal/cwe"
	"github.com/synt0x-lab/pentmax/internal/findings"
	"github.com/synt0x-lab/pentmax/internal/markdown"
	"github.com/synt0x-lab/pentmax/internal/validate"
)

// Limits on single fields. Where Vulnatrix's schema has a limit, this is not
// below it; the texts are bounded by findings.MaxMarkdown once they are mapped.
const (
	maxSummary    = 600
	maxRationale  = 2000
	maxReason     = 300
	maxReferences = 100
	maxURL        = 2000
	maxRelated    = 50
)

// Release is a release whose files belong together and are usable.
type Release struct {
	// Version is the version of the dataset, valid by ValidVersion.
	Version string
	// CWEVersion is the CWE List the dataset was checked against.
	CWEVersion string
	Items      []Item
	// ChecksumsSHA256 and DatasetSHA256 are the hashes of the uploaded files
	// in hexadecimal.
	ChecksumsSHA256, DatasetSHA256 string
}

// CWEVersionDiffers reports whether the dataset was checked against another
// CWE List than the pinned one.
func (r *Release) CWEVersionDiffers() bool { return r.CWEVersion != cwe.Version() }

// Item is a finding of a release, mapped to a library template in en.
type Item struct {
	// ID is the Vulnatrix ID ("VX-MISC-03").
	ID string
	// Approved is false for a text that was not reviewed.
	Approved bool
	Text     findings.TextInput
	// CWE is the primary CWE, 0 when the pinned list does not have it
	// (Note.CWEUnknown).
	CWE  int
	Note findings.InternalNote
	// Retired is set for a withdrawn finding.
	Retired *Retired
}

// Retired says why Vulnatrix withdrew a finding.
type Retired struct {
	// Since is the version that withdrew it.
	Since  string
	Reason string
	// ReplacedBy is the ID of the finding to use instead, if any.
	ReplacedBy string
}

var (
	idPattern         = regexp.MustCompile(`\AVX-[A-Z][A-Z0-9]{0,29}-[0-9]{2}\z`)
	cweVersionPattern = regexp.MustCompile(`\A[0-9]{1,4}\.[0-9]{1,4}(\.[0-9]{1,4})?\z`)
)

// Parse checks the files of a release and maps its findings. Every failure
// that is about the files is a *FileError.
func Parse(f Files) (*Release, error) {
	if err := checkFiles(f); err != nil {
		return nil, err
	}
	schema, err := parseJSON(SchemaFile, f.Schema)
	if err != nil {
		return nil, err
	}
	tree, err := parseJSON(DatasetFile, f.Dataset)
	if err != nil {
		return nil, err
	}
	d := object{file: DatasetFile}
	var ok bool
	if d.m, ok = tree.(map[string]any); !ok {
		return nil, d.bad("")
	}
	// The version decides whether the rest means what Pentmax thinks.
	sv, _ := d.m["schemaVersion"].(string)
	if !ValidVersion(sv) || !strings.HasPrefix(sv, "1.") {
		return nil, &FileError{File: DatasetFile, Reason: ReasonUnsupportedSchema, Path: "schemaVersion"}
	}
	if err := validateSchema(schema, tree); err != nil {
		return nil, err
	}

	checksums, dataset := sha256.Sum256(f.Checksums), sha256.Sum256(f.Dataset)
	r := &Release{ChecksumsSHA256: hex.EncodeToString(checksums[:]), DatasetSHA256: hex.EncodeToString(dataset[:])}
	if r.Version, _ = d.m["datasetVersion"].(string); !ValidVersion(r.Version) {
		return nil, d.bad("datasetVersion")
	}
	if r.CWEVersion, _ = d.m["cweVersion"].(string); !cweVersionPattern.MatchString(r.CWEVersion) {
		return nil, d.bad("cweVersion")
	}
	list, ok := d.m["findings"].([]any)
	if !ok {
		return nil, d.bad("findings")
	}
	if len(list) > MaxFindings {
		return nil, &FileError{File: DatasetFile, Reason: ReasonTooMany, Path: "findings"}
	}
	seen := make(map[string]bool, len(list))
	r.Items = make([]Item, 0, len(list))
	for i, e := range list {
		o, err := toObject(fmt.Sprintf("findings[%d]", i), e)
		if err != nil {
			return nil, err
		}
		it, err := toItem(o)
		if err != nil {
			return nil, err
		}
		if seen[it.ID] {
			return nil, &FileError{File: DatasetFile, Reason: ReasonDuplicate, Path: o.path + ".id"}
		}
		seen[it.ID] = true
		r.Items = append(r.Items, it)
	}
	return r, nil
}

func parseJSON(file string, b []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, &FileError{File: file, Reason: ReasonMalformed}
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, &FileError{File: file, Reason: ReasonMalformed}
	}
	return v, nil
}

// object reads the fields of a JSON object by their exact names. The tree is
// the one the schema validated: decoding into a struct would match names
// without regard to case, so the two could see different values.
type object struct {
	file, path string
	m          map[string]any
}

func toObject(path string, v any) (object, error) {
	o := object{file: DatasetFile, path: path}
	var ok bool
	if o.m, ok = v.(map[string]any); !ok {
		return o, &FileError{File: o.file, Reason: ReasonInvalid, Path: path}
	}
	return o, nil
}

func (o object) at(name string) string {
	if o.path == "" || name == "" {
		return o.path + name
	}
	return o.path + "." + name
}

func (o object) bad(name string) error {
	return &FileError{File: o.file, Reason: ReasonInvalid, Path: o.at(name)}
}

// line returns a required single line of plain text.
func (o object) line(name string, maxLen int) (string, error) {
	s, _ := o.m[name].(string)
	s, ok := validate.Line(s, 1, maxLen)
	if !ok {
		return "", o.bad(name)
	}
	return s, nil
}

// text returns a required Markdown text.
func (o object) text(name string) (string, error) {
	s, _ := o.m[name].(string)
	s, ok := validate.Markdown(s, findings.MaxMarkdown)
	if !ok || strings.TrimSpace(s) == "" {
		return "", o.bad(name)
	}
	return s, nil
}

// child returns an object field, nil when it is absent.
func (o object) child(name string) (*object, error) {
	v, ok := o.m[name]
	if !ok {
		return nil, nil //nolint:nilnil // an absent optional field is not an error
	}
	c, err := toObject(o.at(name), v)
	return &c, err
}

func toItem(o object) (Item, error) {
	var it Item
	if it.ID, _ = o.m["id"].(string); !idPattern.MatchString(it.ID) {
		return it, o.bad("id")
	}
	review, err := o.child("review")
	if err != nil {
		return it, err
	}
	if review == nil {
		return it, o.bad("review")
	}
	status, ok := review.m["status"].(string)
	if !ok {
		return it, review.bad("status")
	}
	it.Approved = status == "approved"
	if it.Text, err = toText(o); err != nil {
		return it, err
	}
	if it.CWE, it.Note, err = toNote(o); err != nil {
		return it, err
	}
	it.Retired, err = toRetired(o)
	return it, err
}

// toText maps the texts of a finding.
func toText(o object) (findings.TextInput, error) {
	var t findings.TextInput
	var err error
	if t.Title, err = o.line("title", findings.MaxTitle); err != nil {
		return t, err
	}
	summary, err := o.line("summary", maxSummary)
	if err != nil {
		return t, err
	}
	description, err := o.text("description")
	if err != nil {
		return t, err
	}
	// The summary is plain text, so it is escaped to be a paragraph.
	t.Description = markdown.EscapeLineStart(markdown.EscapeInline(summary)) + "\n\n" + description
	if validate.MarkdownLength(t.Description) > findings.MaxMarkdown {
		return t, o.bad("description")
	}
	if t.Impact, err = o.text("impact"); err != nil {
		return t, err
	}
	if t.Recommendation, err = o.text("remediation"); err != nil {
		return t, err
	}
	refs, ok := o.m["references"].([]any)
	if !ok || len(refs) > maxReferences {
		return t, o.bad("references")
	}
	lines := make([]string, 0, len(refs))
	for i, e := range refs {
		r, err := toObject(o.at(fmt.Sprintf("references[%d]", i)), e)
		if err != nil {
			return t, err
		}
		title, err := r.line("title", findings.MaxTitle)
		if err != nil {
			return t, err
		}
		link, ok := linkTarget(r.m["url"])
		if !ok {
			return t, r.bad("url")
		}
		lines = append(lines, "- ["+markdown.EscapeInline(title)+"](<"+link+">)")
	}
	t.References = strings.Join(lines, "\n")
	if validate.MarkdownLength(t.References) > findings.MaxMarkdown {
		return t, o.bad("references")
	}
	return t, nil
}

// linkTarget returns an https URL that can stand between the angle brackets of
// a Markdown link as it is.
func linkTarget(v any) (string, bool) {
	s, _ := v.(string)
	if len(s) > maxURL || !strings.HasPrefix(s, "https://") || strings.ContainsAny(s, "<>\"\\ ") {
		return "", false
	}
	if _, ok := validate.Line(s, 1, maxURL); !ok {
		return "", false
	}
	if _, ok := markdown.SafeHref(s); !ok {
		return "", false
	}
	return s, true
}

// toNote maps the CWE of a finding and what goes into its internal note.
func toNote(o object) (int, findings.InternalNote, error) {
	var n findings.InternalNote
	c, err := o.child("cwe")
	if err != nil {
		return 0, n, err
	}
	if c == nil {
		return 0, n, o.bad("cwe")
	}
	var ok bool
	if n.CWE, ok = cweNumber(c.m["primary"]); !ok {
		return 0, n, c.bad("primary")
	}
	primary := n.CWE
	if _, known := cwe.Lookup(primary); !known {
		primary, n.CWEUnknown = 0, true
	}
	if _, has := c.m["rationale"]; has {
		if n.CWERationale, err = c.line("rationale", maxRationale); err != nil {
			return 0, n, err
		}
	}
	if v, has := c.m["related"]; has {
		list, ok := v.([]any)
		if !ok || len(list) > maxRelated {
			return 0, n, c.bad("related")
		}
		for i, e := range list {
			r, ok := cweNumber(e)
			if !ok {
				return 0, n, c.bad(fmt.Sprintf("related[%d]", i))
			}
			n.CWERelated = append(n.CWERelated, r)
		}
	}
	t, err := o.child("typicalCvss")
	if err != nil || t == nil {
		return primary, n, err
	}
	vector, _ := t.m["vector"].(string)
	score, err := cvss.Parse(vector)
	if err != nil || score.Version != cvss.V40 {
		return 0, n, t.bad("vector")
	}
	n.TypicalCVSS = &findings.TypicalCVSS{Vector: score.Vector}
	n.TypicalCVSS.Rationale, err = t.line("rationale", maxRationale)
	return primary, n, err
}

func cweNumber(v any) (int, bool) {
	num, _ := v.(json.Number)
	n, err := strconv.ParseInt(num.String(), 10, 32)
	return int(n), err == nil && n > 0
}

func toRetired(o object) (*Retired, error) {
	c, err := o.child("retired")
	if err != nil || c == nil {
		return nil, err
	}
	var r Retired
	if r.Since, _ = c.m["since"].(string); !ValidVersion(r.Since) {
		return nil, c.bad("since")
	}
	if r.Reason, err = c.line("reason", maxReason); err != nil {
		return nil, err
	}
	if v, has := c.m["replacedBy"]; has {
		if r.ReplacedBy, _ = v.(string); !idPattern.MatchString(r.ReplacedBy) {
			return nil, c.bad("replacedBy")
		}
	}
	return &r, nil
}

// Hash is the SHA-256 of a template's en text and its CWE (0 for none). The
// import stores the hash of what it wrote; a template with another one was
// edited here. Every field is preceded by its length, so text cannot move from
// one field to the next without a new hash.
func Hash(t findings.TextInput, weakness int) [sha256.Size]byte {
	h := sha256.New()
	var n [8]byte
	put := func(v uint64) {
		binary.BigEndian.PutUint64(n[:], v)
		h.Write(n[:])
	}
	for _, s := range []string{t.Title, t.Description, t.Impact, t.Recommendation, t.References} {
		put(uint64(len(s)))
		io.WriteString(h, s) //nolint:errcheck // a hash never fails
	}
	put(uint64(min(max(weakness, 0), math.MaxInt32)))
	return [sha256.Size]byte(h.Sum(nil))
}
