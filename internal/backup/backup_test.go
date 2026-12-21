package backup

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/storage"
)

var testCols = []Column{
	{Name: "id", Type: "binary", Kind: kindBinary},
	{Name: "name", Type: "varchar", Kind: kindText},
	{Name: "n", Type: "bigint", Kind: kindText},
	{Name: "at", Type: "datetime", Kind: kindDateTime},
	{Name: "day", Type: "date", Kind: kindDate},
	{Name: "doc", Type: "json", Kind: kindText},
}

// TestRowRoundTrip: every kind survives encoding byte for byte, NULL stays
// NULL, and malformed rows are refused.
func TestRowRoundTrip(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 11, 28, 10, 11, 12, 345678000, time.UTC)
	in := []any{
		[]byte{0, 1, 2, 0xff},
		[]byte("Ünïcödé <b>&</b>\n\"q\"" + string(rune(0x202e))), []byte("18446744073709551615"),
		at, at, []byte(`{"a": [1, 2]}`),
	}
	line, err := encodeRow(testCols, in)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Count(line, []byte("\n")) != 1 || line[len(line)-1] != '\n' {
		t.Fatalf("line %q is not one line", line)
	}
	got, err := decodeRow(testCols, line[:len(line)-1])
	if err != nil {
		t.Fatal(err)
	}
	want := []any{[]byte{0, 1, 2, 0xff}, string(in[1].([]byte)), "18446744073709551615", "2026-11-28 10:11:12.345678", "2026-11-28", `{"a": [1, 2]}`}
	for i := range want {
		if fmt.Sprint(got[i]) != fmt.Sprint(want[i]) {
			t.Errorf("column %s = %q, want %q", testCols[i].Name, got[i], want[i])
		}
	}

	nulls, err := encodeRow(testCols, make([]any, len(testCols)))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := decodeRow(testCols, bytes.TrimSuffix(nulls, []byte("\n"))); err != nil || got[0] != nil || got[5] != nil {
		t.Errorf("NULL row = %v, %v", got, err)
	}

	if _, err := encodeRow(testCols[1:2], []any{[]byte{0xff, 0xfe}}); err == nil {
		t.Error("invalid UTF-8 in a text column was encoded")
	}
	for _, bad := range []string{
		`["AA==", "x", "1", "2026-11-28 10:11:12.000000", "2026-11-28"]`,       // too few
		`["AA==", "x", 1, "2026-11-28 10:11:12.000000", "2026-11-28", null]`,   // number
		`["AA=", "x", "1", "2026-11-28 10:11:12.000000", "2026-11-28", null]`,  // bad base64
		`["AA==", "x", "1", "2026-11-28T10:11:12Z", "2026-11-28", null]`,       // other time layout
		`["AA==", "x", "1", "2026-11-28 10:11:12.000000", "28.11.2026", null]`, // other date layout
		`{"id": "AA=="}`, // object
	} {
		if _, err := decodeRow(testCols, []byte(bad)); err == nil {
			t.Errorf("decoded %s", bad)
		}
	}
}

func TestReadLine(t *testing.T) {
	t.Parallel()
	br := bufio.NewReaderSize(strings.NewReader("a\n"+strings.Repeat("b", 100<<10)+"\nlast"), 16)
	if l, err := readLine(br); err != nil || string(l) != "a" {
		t.Fatalf("first = %q, %v", l, err)
	}
	if l, err := readLine(br); err != nil || len(l) != 100<<10 {
		t.Fatalf("long line = %d bytes, %v", len(l), err)
	}
	if _, err := readLine(br); err == nil || errors.Is(err, io.EOF) {
		t.Fatalf("a final line without newline: %v", err)
	}
	if _, err := readLine(bufio.NewReader(strings.NewReader(""))); !errors.Is(err, io.EOF) {
		t.Fatalf("empty input: %v", err)
	}
}

func TestInsertStatement(t *testing.T) {
	t.Parallel()
	tb := &Table{Name: "organization_settings", Columns: []Column{{Name: "id"}, {Name: "review_required"}}}
	if got := insertStatement(tb, 2); got != "INSERT INTO `organization_settings` (`id`, `review_required`) VALUES (?, ?), (?, ?)" {
		t.Errorf("insert = %s", got)
	}
	tb.Seeded = true
	if got := insertStatement(tb, 1); !strings.HasSuffix(got, " AS new ON DUPLICATE KEY UPDATE `id` = new.`id`, `review_required` = new.`review_required`") {
		t.Errorf("upsert = %s", got)
	}
}

// TestClassification: the fixed lists agree with each other.
func TestClassification(t *testing.T) {
	t.Parallel()
	for _, kc := range keyColumns {
		if tables[kc.table] != data {
			t.Errorf("key column %s.%s is not in a copied data table", kc.table, kc.column)
		}
	}
	for _, bt := range blobTables {
		if tables[bt.table] != data {
			t.Errorf("blob table %s is not a copied data table", bt.table)
		}
	}
	for name := range tables {
		if !tableNamePattern.MatchString(name) || name == versionTable {
			t.Errorf("table %q", name)
		}
	}
}

// fakeArchive describes an archive built by hand.
type fakeArchive struct {
	manifest Manifest
	// members are written between the manifest and end.json, in order.
	members []fakeMember
	end     func(*End)
	keys    *audit.Keyring
}

type fakeMember struct {
	name string
	body []byte
}

var testTable = Table{Name: "report_template_versions", Columns: []Column{
	{Name: "id", Type: "binary", Kind: kindBinary}, {Name: "size", Type: "bigint", Kind: kindText},
}}

// Audit keys of the hand-built archives.
const (
	testAuditKey  = "Tb4Xq9Lm2Vr7Kd1Hz5Nc8Wf3Pj6Ys0Ue4Ga9Mo" // Test fixture. gitleaks:allow
	otherAuditKey = "Qw8Er4Ty6Ui2Op0As5Df7Gh1Jk3Lz9Xc"       // Test fixture. gitleaks:allow
)

const blobKey = "0123456789abcdef0123456789abcdef" // A blob name, not a key. gitleaks:allow

func chunk(t *testing.T, rows ...string) []byte {
	t.Helper()
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	for _, r := range rows {
		_, _ = io.WriteString(gz, r+"\n")
	}
	_ = gz.Close()
	return b.Bytes()
}

func keyring(t *testing.T, key string) *audit.Keyring {
	t.Helper()
	k, err := audit.NewKeyring([]byte(key))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// validArchive has one table chunk with one row that owns one blob.
func validArchive(t *testing.T) fakeArchive {
	t.Helper()
	// A copy of testTable with its own columns: parallel subtests mutate
	// the manifest.
	table := testTable
	table.Columns = slices.Clone(testTable.Columns)
	return fakeArchive{
		manifest: Manifest{
			Format: Format, SnapshotAt: time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC), PentmaxVersion: "test",
			SchemaVersion: 13, Tables: []Table{table}, KeyIDs: map[string][]string{},
		},
		members: []fakeMember{
			{"db/report_template_versions/000001.jsonl.gz", chunk(t, `["ASNFZ4mrze8BI0VniavN7w==", "5"]`)},
			{"templates/" + blobKey, []byte("hello")},
		},
		keys: keyring(t, testAuditKey),
	}
}

// build writes the archive like Create does, deriving end.json from what
// was written unless f.end changes it afterwards.
func (f fakeArchive) build(t *testing.T, r age.Recipient) []byte {
	t.Helper()
	var out bytes.Buffer
	enc, err := age.Encrypt(&out, r)
	if err != nil {
		t.Fatal(err)
	}
	w := &writer{tw: tar.NewWriter(enc), chain: newChain(), mtime: f.manifest.SnapshotAt}
	mb, _ := json.Marshal(f.manifest)
	if err := w.member(memberManifest, mb); err != nil {
		t.Fatal(err)
	}
	end := End{Format: Format, Missing: []string{}}
	counts := map[string]*TableCount{}
	for _, tb := range f.manifest.Tables {
		end.Tables = append(end.Tables, TableCount{Name: tb.Name})
	}
	for i := range end.Tables {
		counts[end.Tables[i].Name] = &end.Tables[i]
	}
	for _, m := range f.members {
		if err := w.member(m.name, m.body); err != nil {
			t.Fatal(err)
		}
		if g := chunkNamePattern.FindStringSubmatch(m.name); g != nil && counts[g[1]] != nil {
			counts[g[1]].Chunks++
			if gz, err := gzip.NewReader(bytes.NewReader(m.body)); err == nil {
				b, _ := io.ReadAll(gz)
				counts[g[1]].Rows += int64(bytes.Count(b, []byte("\n")))
			}
		}
		if strings.HasPrefix(m.name, "templates/") {
			end.Templates++
			end.TemplateBytes += int64(len(m.body))
		}
	}
	end.Members, end.Chain = w.chain.members, w.chain.hex()
	if f.end != nil {
		f.end(&end)
	}
	in, _ := end.macInput()
	end.MACKeyID, end.MAC = f.keys.DetailMAC(macPurpose, in)
	eb, _ := json.Marshal(end)
	if err := w.header(memberEnd, int64(len(eb))); err != nil {
		t.Fatal(err)
	}
	_, _ = w.tw.Write(eb)
	_ = w.tw.Close()
	_ = enc.Close()
	return out.Bytes()
}

// TestReaderChecks: a well-formed archive verifies; every structural
// deviation, a forged MAC and the wrong identity are refused as archive
// errors.
func TestReaderChecks(t *testing.T) {
	t.Parallel()
	k, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	keys := keyring(t, testAuditKey)
	verifyArchive := func(b []byte, ids ...age.Identity) (Summary, error) {
		if len(ids) == 0 {
			ids = []age.Identity{k}
		}
		return Verify(t.Context(), bytes.NewReader(b), ids, keys)
	}

	s, err := verifyArchive(validArchive(t).build(t, k.Recipient()))
	if err != nil {
		t.Fatalf("valid archive: %v", err)
	}
	if s.End.Templates != 1 || s.End.Tables[0].Rows != 1 || s.Manifest.SchemaVersion != 13 {
		t.Errorf("summary = %+v", s)
	}

	other, _ := age.GenerateHybridIdentity()
	if _, err := verifyArchive(validArchive(t).build(t, k.Recipient()), other); !IsArchiveError(err) {
		t.Errorf("wrong identity: %v", err)
	}

	// Archives made for an X25519 key, before only post-quantum recipients
	// were accepted, stay readable.
	legacy, err := age.GenerateX25519Identity() //nolint:staticcheck // SA1019: see above.
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifyArchive(validArchive(t).build(t, legacy.Recipient()), legacy); err != nil {
		t.Errorf("X25519 archive: %v", err)
	}

	for name, mutate := range map[string]func(f *fakeArchive){
		"forged MAC":          func(f *fakeArchive) { f.keys = keyring(t, otherAuditKey) },
		"row count":           func(f *fakeArchive) { f.end = func(e *End) { e.Tables[0].Rows = 2 } },
		"blob count":          func(f *fakeArchive) { f.end = func(e *End) { e.Templates = 0 } },
		"chain":               func(f *fakeArchive) { f.end = func(e *End) { e.Chain = strings.Repeat("0", 64) } },
		"missing not missing": func(f *fakeArchive) { f.end = func(e *End) { e.Missing = []string{"templates/" + blobKey} } },
		"blob without row":    func(f *fakeArchive) { f.members[1].name = "templates/" + strings.Repeat("f", 32) },
		"blob size":           func(f *fakeArchive) { f.members[1].body = []byte("hello!") },
		"blob not listed":     func(f *fakeArchive) { f.members = f.members[:1] },
		"blob twice":          func(f *fakeArchive) { f.members = append(f.members, f.members[1]) },
		"chunk after blob":    func(f *fakeArchive) { f.members = []fakeMember{f.members[1], f.members[0]} },
		"chunk numbering":     func(f *fakeArchive) { f.members[0].name = "db/report_template_versions/000002.jsonl.gz" },
		"chunk of no table":   func(f *fakeArchive) { f.members[0].name = "db/users/000001.jsonl.gz" },
		"empty chunk":         func(f *fakeArchive) { f.members[0].body = chunk(t) },
		"bad row":             func(f *fakeArchive) { f.members[0].body = chunk(t, `["ASNFZ4mrze8BI0VniavN7w=="]`) },
		"not gzip":            func(f *fakeArchive) { f.members[0].body = []byte("plain") },
		"unknown member":      func(f *fakeArchive) { f.members = append(f.members, fakeMember{"notes.txt", []byte("x")}) },
		"path traversal":      func(f *fakeArchive) { f.members = append(f.members, fakeMember{"../evil", []byte("x")}) },
		"format":              func(f *fakeArchive) { f.manifest.Format = "pentmax-backup/2" },
		"unknown kind":        func(f *fakeArchive) { f.manifest.Tables[0].Columns[1].Kind = "float" },
		"kind mismatch":       func(f *fakeArchive) { f.manifest.Tables[0].Columns[1].Kind = kindBinary },
		"unknown key ring":    func(f *fakeArchive) { f.manifest.KeyIDs["ssh"] = []string{"x"} },
		"no schema version":   func(f *fakeArchive) { f.manifest.SchemaVersion = 0 },
		"invalid table name":  func(f *fakeArchive) { f.manifest.Tables[0].Name = "x`; DROP TABLE users" },
		"duplicate row owners": func(f *fakeArchive) {
			f.members[0].body = chunk(t, `["ASNFZ4mrze8BI0VniavN7w==", "5"]`, `["ASNFZ4mrze8BI0VniavN7w==", "5"]`)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := validArchive(t)
			mutate(&f)
			if _, err := verifyArchive(f.build(t, k.Recipient())); !IsArchiveError(err) {
				t.Errorf("verify = %v, want an archive error", err)
			}
		})
	}

	// Members after end.json.
	b := validArchive(t).build(t, k.Recipient())
	plain, err := age.Decrypt(bytes.NewReader(b), k)
	if err != nil {
		t.Fatal(err)
	}
	var tarBuf bytes.Buffer
	_, _ = io.Copy(&tarBuf, plain)
	tr := tar.NewReader(bytes.NewReader(tarBuf.Bytes()))
	var rebuilt bytes.Buffer
	enc, _ := age.Encrypt(&rebuilt, k.Recipient())
	tw := tar.NewWriter(enc)
	for {
		hdr, err := tr.Next()
		if err != nil {
			break
		}
		body, _ := io.ReadAll(tr)
		_ = tw.WriteHeader(hdr)
		_, _ = tw.Write(body)
	}
	_ = tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: "templates/" + blobKey, Size: 5, Mode: 0o600})
	_, _ = tw.Write([]byte("later"))
	_ = tw.Close()
	_ = enc.Close()
	if _, err := verifyArchive(rebuilt.Bytes()); !IsArchiveError(err) {
		t.Errorf("member after end.json: %v", err)
	}
}

// TestChangedBetweenPasses: with the digests of a first pass, a member that
// differs is refused before the handler sees it (rows), or reported with
// its key so that the caller can remove it (blobs).
func TestChangedBetweenPasses(t *testing.T) {
	t.Parallel()
	k, _ := age.GenerateHybridIdentity()
	keys := keyring(t, testAuditKey)
	first := validArchive(t)
	_, digests, err := verify(t.Context(), bytes.NewReader(first.build(t, k.Recipient())), []age.Identity{k}, keys)
	if err != nil {
		t.Fatal(err)
	}

	second := validArchive(t)
	second.members[1].body = []byte("HELLO")
	var stored []string
	h := handler{
		rows: func(*Table, [][]Value) error { return nil },
		blob: func(prefix, key string, _ int64, r io.Reader) error {
			_, _ = io.Copy(io.Discard, r)
			stored = append(stored, prefix+key)
			return nil
		},
	}
	_, _, _, err = readArchive(t.Context(), bytes.NewReader(second.build(t, k.Recipient())), []age.Identity{k}, keys, digests, h)
	var ce *ChangedError
	if !errors.As(err, &ce) || !ce.Blob || ce.Key != blobKey || ce.Prefix != prefixTemplates || len(stored) != 1 {
		t.Fatalf("changed blob: %v (%+v), stored %v", err, ce, stored)
	}

	third := validArchive(t)
	third.members[0].body = chunk(t, `["ASNFZ4mrze8BI0VniavN7w==",  "5"]`)
	rowsSeen := 0
	h.rows = func(*Table, [][]Value) error { rowsSeen++; return nil }
	_, _, _, err = readArchive(t.Context(), bytes.NewReader(third.build(t, k.Recipient())), []age.Identity{k}, keys, digests, h)
	if !errors.As(err, &ce) || ce.Blob || rowsSeen != 0 {
		t.Fatalf("changed chunk: %v, rows seen %d", err, rowsSeen)
	}
}

func TestBlobSizes(t *testing.T) {
	t.Parallel()
	id := []byte("\x01\x23\x45\x67\x89\xab\xcd\xef\x01\x23\x45\x67\x89\xab\xcd\xef")
	ref, err := blobOf(blobTables[0], id, []byte("100"))
	if err != nil || ref.name != "files/"+blobKey || ref.size != storage.CiphertextSize(100) {
		t.Errorf("attachment blob = %+v, %v", ref, err)
	}
	ref, err = blobOf(blobTables[1], id, "100")
	if err != nil || ref.name != "templates/"+blobKey || ref.size != 100 {
		t.Errorf("template blob = %+v, %v", ref, err)
	}
	if _, err := blobOf(blobTables[1], id[:15], "1"); err == nil {
		t.Error("short ID accepted")
	}
	if _, err := blobOf(blobTables[1], id, "-1"); err == nil {
		t.Error("negative size accepted")
	}
}

// FuzzDecodeRow: arbitrary lines never panic, and what decodes re-encodes
// to a line that decodes to the same values.
func FuzzDecodeRow(f *testing.F) {
	f.Add([]byte(`["AA==", "x", "1", "2026-11-28 10:11:12.000000", "2026-11-28", null]`))
	f.Add([]byte(`[null, null, null, null, null, null]`))
	f.Add([]byte(`["", "\u202e", "", "2026-11-28 10:11:12.123456", "2026-02-28", "{}"]`))
	f.Fuzz(func(t *testing.T, line []byte) {
		row, err := decodeRow(testCols, line)
		if err != nil {
			return
		}
		in := make([]any, len(row))
		for i, v := range row {
			switch x := v.(type) {
			case string:
				in[i] = []byte(x)
			default:
				in[i] = x
			}
		}
		again, err := encodeRow(testCols, in)
		if err != nil {
			// Decoded text that is not valid UTF-8 cannot come from MySQL.
			return
		}
		row2, err := decodeRow(testCols, bytes.TrimSuffix(again, []byte("\n")))
		if err != nil || fmt.Sprint(row2) != fmt.Sprint(row) {
			t.Fatalf("round trip of %q: %v / %v (%v)", line, row, row2, err)
		}
	})
}
