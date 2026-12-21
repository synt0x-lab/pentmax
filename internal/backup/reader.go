package backup

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"slices"
	"strconv"
	"time"

	"filippo.io/age"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/storage"
)

// Value is one decoded column value: nil for NULL, []byte for binary
// columns, string otherwise.
type Value = any

// handler receives the content of an archive while it is read. A nil
// function skips that kind of member.
type handler struct {
	// manifest is called once, before any other member.
	manifest func(*Manifest) error
	// rows is called once per table chunk with its decoded rows.
	rows func(t *Table, rows [][]Value) error
	// blob is called for each blob with exactly size bytes in r; it must
	// read all of them.
	blob func(prefix, key string, size int64, r io.Reader) error
}

// ChangedError reports a member whose digest differs from the one the
// first pass recorded: the archive changed between the passes.
type ChangedError struct {
	Member string
	// Blob is set when the member was a blob that the handler may already
	// have stored, so the caller can remove it.
	Blob   bool
	Prefix string
	Key    string
}

func (e *ChangedError) Error() string {
	return fmt.Sprintf("member %s changed since the archive was verified", e.Member)
}

// readArchive reads and checks an archive: the age layer with the
// identities, the member order and limits, every row's encoding, the blobs
// against the rows that own them, the counts, the digest chain and the MAC.
// With expect (the digests of an earlier pass) every member must match its
// recorded digest before it reaches the handler (blobs: before the next
// member). It returns the manifest, end.json and the member digests.
//
// The MAC is checked only at the end, so a handler that writes must run on
// an archive that an earlier pass has verified.
func readArchive(ctx context.Context, src io.Reader, ids []age.Identity, keys *audit.Keyring, expect []memberDigest, h handler) (*Manifest, *End, []memberDigest, error) {
	dec, err := age.Decrypt(src, ids...)
	if err != nil {
		var nm *age.NoIdentityMatchError
		if errors.As(err, &nm) {
			return nil, nil, nil, fmt.Errorf("the identity does not decrypt this archive: %w", err)
		}
		return nil, nil, nil, fmt.Errorf("%w: %w", errFormat, err)
	}
	r := &archiveReader{tr: tar.NewReader(dec), chain: newChain(), expect: expect, h: h, expected: map[string]int64{}}
	if err := r.run(ctx); err != nil {
		return nil, nil, nil, err
	}
	// age authenticates the end of the stream only when it is read: drain
	// whatever follows the tar end marker.
	if _, err := io.Copy(io.Discard, dec); err != nil {
		return nil, nil, nil, fmt.Errorf("%w: %w", errFormat, err)
	}
	if err := r.finish(keys); err != nil {
		return nil, nil, nil, err
	}
	return r.manifest, r.end, r.digests, nil
}

type archiveReader struct {
	tr       *tar.Reader
	chain    *chain
	expect   []memberDigest
	digests  []memberDigest
	h        handler
	manifest *Manifest
	end      *End
	// table is the index of the table whose chunks may come next; chunk
	// the number of its last chunk.
	table, chunk int
	counts       []TableCount
	// expected maps blob members to their sizes, from the rows; seen holds
	// the blobs read.
	expected map[string]int64
	seen     map[string]bool
	files    int
	fileB    int64
	tmpls    int
	tmplB    int64
	blobs    bool // a blob member has been read: no more chunks
}

func (r *archiveReader) run(ctx context.Context) error {
	r.seen = map[string]bool{}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		hdr, err := r.tr.Next()
		if errors.Is(err, io.EOF) {
			if r.end == nil {
				return fmt.Errorf("%w: the archive ends before end.json (truncated?)", errFormat)
			}
			return nil
		}
		if err != nil {
			return fmt.Errorf("%w: %w", errFormat, err)
		}
		if hdr.Typeflag != tar.TypeReg || hdr.Size < 0 {
			return fmt.Errorf("%w: unexpected member %q", errFormat, hdr.Name)
		}
		if r.end != nil {
			return fmt.Errorf("%w: member %q after end.json", errFormat, hdr.Name)
		}
		if r.manifest == nil && hdr.Name != memberManifest {
			return fmt.Errorf("%w: the archive does not start with the manifest", errFormat)
		}
		switch {
		case hdr.Name == memberManifest:
			err = r.readManifest(hdr)
		case hdr.Name == memberEnd:
			err = r.readEnd(hdr)
		case chunkNamePattern.MatchString(hdr.Name):
			err = r.readChunk(hdr)
		case blobNamePattern.MatchString(hdr.Name):
			err = r.readBlob(hdr)
		default:
			err = fmt.Errorf("%w: unexpected member %q", errFormat, hdr.Name)
		}
		if err != nil {
			return err
		}
	}
}

// whole reads a member of at most limit bytes and checks its digest.
func (r *archiveReader) whole(hdr *tar.Header, limit int64) ([]byte, error) {
	if hdr.Size > limit {
		return nil, fmt.Errorf("%w: member %s is too large (%d bytes)", errFormat, hdr.Name, hdr.Size)
	}
	b, err := io.ReadAll(r.tr)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errFormat, err)
	}
	if hdr.Name != memberEnd {
		if err := r.record(hdr.Name, int64(len(b)), sha256.Sum256(b)); err != nil {
			return nil, err
		}
	}
	return b, nil
}

// record adds a member to the chain and the digest list, and compares it
// with the earlier pass.
func (r *archiveReader) record(name string, size int64, sum [32]byte) error {
	i := len(r.digests)
	d := memberDigest{name: name, size: size, digest: sum}
	r.digests = append(r.digests, d)
	r.chain.add(name, size, sum)
	if r.expect != nil && (i >= len(r.expect) || r.expect[i] != d) {
		return &ChangedError{Member: name}
	}
	return nil
}

func (r *archiveReader) readManifest(hdr *tar.Header) error {
	if r.manifest != nil {
		return fmt.Errorf("%w: a second manifest", errFormat)
	}
	b, err := r.whole(hdr, maxManifestBytes)
	if err != nil {
		return err
	}
	var m Manifest
	if err := strictJSON(b, &m); err != nil {
		return fmt.Errorf("%w: manifest: %w", errFormat, err)
	}
	if err := checkManifest(&m); err != nil {
		return err
	}
	r.manifest = &m
	r.counts = make([]TableCount, len(m.Tables))
	for i, t := range m.Tables {
		r.counts[i].Name = t.Name
	}
	if r.h.manifest != nil {
		return r.h.manifest(&m)
	}
	return nil
}

func (r *archiveReader) readChunk(hdr *tar.Header) error {
	g := chunkNamePattern.FindStringSubmatch(hdr.Name)
	name, n := g[1], g[2]
	num, _ := strconv.Atoi(n)
	if r.blobs {
		return fmt.Errorf("%w: table chunk %s after the blobs", errFormat, hdr.Name)
	}
	// Chunks come table by table in manifest order, numbered from 1.
	for r.table < len(r.manifest.Tables) && r.manifest.Tables[r.table].Name != name {
		r.table++
		r.chunk = 0
	}
	if r.table == len(r.manifest.Tables) || num != r.chunk+1 {
		return fmt.Errorf("%w: unexpected chunk %s", errFormat, hdr.Name)
	}
	r.chunk = num
	t := &r.manifest.Tables[r.table]

	b, err := r.whole(hdr, maxChunkBytes)
	if err != nil {
		return err
	}
	gz, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return fmt.Errorf("%w: chunk %s: %w", errFormat, hdr.Name, err)
	}
	// Uncompressed, a chunk is at most chunkBytes plus one row.
	br := bufio.NewReaderSize(io.LimitReader(gz, chunkBytes+maxLineBytes+1), 64<<10)
	var rows [][]Value
	read := int64(0)
	for {
		line, err := readLine(br)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("%w: chunk %s: %w", errFormat, hdr.Name, err)
		}
		read += int64(len(line)) + 1
		if read > chunkBytes+maxLineBytes {
			return fmt.Errorf("%w: chunk %s is too large uncompressed", errFormat, hdr.Name)
		}
		row, err := decodeRow(t.Columns, line)
		if err != nil {
			return fmt.Errorf("%w: chunk %s row %d: %w", errFormat, hdr.Name, len(rows)+1, err)
		}
		if err := r.expectBlob(t, row); err != nil {
			return err
		}
		rows = append(rows, row)
	}
	if err := gz.Close(); err != nil {
		return fmt.Errorf("%w: chunk %s: %w", errFormat, hdr.Name, err)
	}
	if len(rows) == 0 {
		return fmt.Errorf("%w: empty chunk %s", errFormat, hdr.Name)
	}
	r.counts[r.table].Rows += int64(len(rows))
	r.counts[r.table].Chunks++
	if r.h.rows != nil {
		return r.h.rows(t, rows)
	}
	return nil
}

// readLine returns the next line without its newline; a final line without
// one is an error (every row ends with a newline).
func readLine(br *bufio.Reader) ([]byte, error) {
	var line []byte
	for {
		frag, err := br.ReadSlice('\n')
		if len(line)+len(frag) > maxLineBytes {
			return nil, errors.New("row too long")
		}
		line = append(line, frag...)
		switch {
		case err == nil:
			return line[:len(line)-1], nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, io.EOF) && len(line) == 0:
			return nil, io.EOF
		case errors.Is(err, io.EOF):
			return nil, errors.New("last row without a newline")
		default:
			return nil, err
		}
	}
}

// decodeRow decodes and checks one row.
func decodeRow(cols []Column, line []byte) ([]Value, error) {
	var raw []*string
	if err := json.Unmarshal(line, &raw); err != nil {
		return nil, err
	}
	if len(raw) != len(cols) {
		return nil, fmt.Errorf("%d values for %d columns", len(raw), len(cols))
	}
	out := make([]Value, len(raw))
	for i, p := range raw {
		if p == nil {
			continue
		}
		switch cols[i].Kind {
		case kindBinary:
			b, err := base64.StdEncoding.Strict().DecodeString(*p)
			if err != nil {
				return nil, fmt.Errorf("column %s: %w", cols[i].Name, err)
			}
			out[i] = b
		case kindDateTime:
			if _, err := time.Parse(layoutDateTime, *p); err != nil {
				return nil, fmt.Errorf("column %s: %w", cols[i].Name, err)
			}
			out[i] = *p
		case kindDate:
			if _, err := time.Parse(layoutDate, *p); err != nil {
				return nil, fmt.Errorf("column %s: %w", cols[i].Name, err)
			}
			out[i] = *p
		default:
			out[i] = *p
		}
	}
	return out, nil
}

// expectBlob records the blob a row of a blob table owns.
func (r *archiveReader) expectBlob(t *Table, row []Value) error {
	for _, bt := range blobTables {
		if bt.table != t.Name {
			continue
		}
		var idVal, sizeVal Value
		for i, c := range t.Columns {
			switch c.Name {
			case bt.idCol:
				idVal = row[i]
			case bt.sizeCol:
				sizeVal = row[i]
			}
		}
		ref, err := blobOf(bt, idVal, sizeVal)
		if err != nil {
			return fmt.Errorf("%w: %w", errFormat, err)
		}
		if _, dup := r.expected[ref.name]; dup {
			return fmt.Errorf("%w: two rows own %s", errFormat, ref.name)
		}
		r.expected[ref.name] = ref.size
	}
	return nil
}

func (r *archiveReader) readBlob(hdr *tar.Header) error {
	r.blobs = true
	size, ok := r.expected[hdr.Name]
	switch {
	case !ok:
		return fmt.Errorf("%w: blob %s belongs to no row", errFormat, hdr.Name)
	case r.seen[hdr.Name]:
		return fmt.Errorf("%w: blob %s twice", errFormat, hdr.Name)
	case hdr.Size != size:
		return fmt.Errorf("%w: blob %s has %d bytes, its row says %d", errFormat, hdr.Name, hdr.Size, size)
	}
	r.seen[hdr.Name] = true
	g := blobNamePattern.FindStringSubmatch(hdr.Name)
	prefix, key := g[1]+"/", g[2]
	if !storage.ValidKey(key) {
		return fmt.Errorf("%w: invalid blob name %s", errFormat, hdr.Name)
	}

	sum := sha256.New()
	body := io.TeeReader(r.tr, sum)
	if r.h.blob != nil {
		err := r.h.blob(prefix, key, hdr.Size, body)
		// Whatever the handler left unread still counts for the digest.
		if _, cerr := io.Copy(io.Discard, body); cerr != nil && err == nil {
			err = fmt.Errorf("%w: %w", errFormat, cerr)
		}
		if err != nil {
			return err
		}
	} else if _, err := io.Copy(io.Discard, body); err != nil {
		return fmt.Errorf("%w: %w", errFormat, err)
	}
	var d [32]byte
	copy(d[:], sum.Sum(nil))
	if err := r.record(hdr.Name, hdr.Size, d); err != nil {
		var ce *ChangedError
		if errors.As(err, &ce) {
			ce.Blob, ce.Prefix, ce.Key = true, prefix, key
		}
		return err
	}
	if prefix == prefixFiles {
		r.files++
		r.fileB += hdr.Size
	} else {
		r.tmpls++
		r.tmplB += hdr.Size
	}
	return nil
}

func (r *archiveReader) readEnd(hdr *tar.Header) error {
	b, err := r.whole(hdr, maxEndBytes)
	if err != nil {
		return err
	}
	var e End
	if err := strictJSON(b, &e); err != nil {
		return fmt.Errorf("%w: end.json: %w", errFormat, err)
	}
	r.end = &e
	return nil
}

// finish checks end.json against what was read, then the MAC.
func (r *archiveReader) finish(keys *audit.Keyring) error {
	e := r.end
	switch {
	case e.Format != Format:
		return fmt.Errorf("%w: end.json format %q", errFormat, e.Format)
	case len(e.Missing) > maxMissing:
		return fmt.Errorf("%w: too many missing blobs", errFormat)
	}
	// The MAC first: counts of a forged archive are not worth reporting.
	input, err := e.macInput()
	if err != nil {
		return err
	}
	if keys == nil || !keys.CheckDetailMAC(e.MACKeyID, macPurpose, input, e.MAC) {
		return errAuthentication
	}
	if e.Chain != r.chain.hex() || e.Members != r.chain.members {
		return fmt.Errorf("%w: the member digests do not match end.json", errAuthentication)
	}
	if !slices.Equal(e.Tables, r.counts) {
		return fmt.Errorf("%w: the table counts do not match end.json", errFormat)
	}
	if e.Files != r.files || e.FileBytes != r.fileB || e.Templates != r.tmpls || e.TemplateBytes != r.tmplB {
		return fmt.Errorf("%w: the blob counts do not match end.json", errFormat)
	}
	missing := map[string]bool{}
	for _, m := range e.Missing {
		if _, ok := r.expected[m]; !ok || r.seen[m] || missing[m] {
			return fmt.Errorf("%w: invalid missing blob %q", errFormat, m)
		}
		missing[m] = true
	}
	for name := range r.expected {
		if !r.seen[name] && !missing[name] {
			return fmt.Errorf("%w: blob %s is neither in the archive nor listed as missing", errFormat, name)
		}
	}
	return nil
}

// strictJSON decodes exactly one JSON value without unknown fields.
func strictJSON(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if d.More() {
		return errors.New("trailing data")
	}
	return nil
}

// Summary describes a verified archive.
type Summary struct {
	Manifest Manifest
	End      End
	// Digest is the SHA-256 of the archive file as read.
	Digest string
	Bytes  int64
}

// Verify reads a whole archive and checks it without writing anything:
// decryption with the identities, structure, every row and blob, the
// counts, and the MAC under the audit keys.
func Verify(ctx context.Context, src io.Reader, ids []age.Identity, keys *audit.Keyring) (Summary, error) {
	s, _, err := verify(ctx, src, ids, keys)
	return s, err
}

func verify(ctx context.Context, src io.Reader, ids []age.Identity, keys *audit.Keyring) (Summary, []memberDigest, error) {
	cr := &countingReader{r: src, h: sha256.New()}
	m, e, digests, err := readArchive(ctx, cr, ids, keys, nil, handler{})
	if err != nil {
		return Summary{}, nil, err
	}
	return Summary{Manifest: *m, End: *e, Digest: hex.EncodeToString(cr.h.Sum(nil)), Bytes: cr.n}, digests, nil
}

// countingReader counts and hashes what is read through it.
type countingReader struct {
	r io.Reader
	h hash.Hash
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.h.Write(p[:n])
	c.n += int64(n)
	return n, err
}
