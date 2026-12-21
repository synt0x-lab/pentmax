package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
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
	"unicode/utf8"

	"filippo.io/age"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/db"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/storage"
)

// Options are the dependencies of Create.
type Options struct {
	// DB is the application pool; Create only reads, in one read-only
	// REPEATABLE READ transaction.
	DB *sql.DB
	// Files is the storage backend of the attachments, Templates the store
	// of the report template versions.
	Files, Templates storage.Backend
	// AuditKeys sign the archive (the current key).
	AuditKeys *audit.Keyring
	// Recipients are the age recipients the archive is encrypted to.
	Recipients []age.Recipient
	// Version is the Pentmax version recorded in the manifest.
	Version string
	// Now defaults to time.Now.
	Now func() time.Time
}

// Result describes a finished archive.
type Result struct {
	SnapshotAt, FinishedAt time.Time
	SchemaVersion          int64
	InstanceID             string
	Tables                 int
	Rows                   int64
	Files                  int
	FileBytes              int64
	Templates              int
	TemplateBytes          int64
	// Missing are blobs whose rows the snapshot holds but which were gone
	// when they were copied.
	Missing []string
	// ArchiveBytes and ArchiveSHA256 describe the encrypted output.
	ArchiveBytes  int64
	ArchiveSHA256 [32]byte
	// Chain is the member digest chain the MAC covers.
	Chain string
}

// blobRef is a blob to copy after the database snapshot.
type blobRef struct {
	store storage.Backend
	name  string // member name, e.g. files/<id>
	key   string
	size  int64
}

// writer assembles an archive.
type writer struct {
	tw    *tar.Writer
	chain *chain
	mtime time.Time
}

func (w *writer) header(name string, size int64) error {
	return w.tw.WriteHeader(&tar.Header{
		Typeflag: tar.TypeReg, Name: name, Mode: 0o600, Size: size, ModTime: w.mtime, Format: tar.FormatUSTAR,
	})
}

// member writes a whole member and adds it to the chain.
func (w *writer) member(name string, b []byte) error {
	if err := w.header(name, int64(len(b))); err != nil {
		return err
	}
	if _, err := w.tw.Write(b); err != nil {
		return err
	}
	w.chain.add(name, int64(len(b)), sha256.Sum256(b))
	return nil
}

// stream copies exactly size bytes from r into a member.
func (w *writer) stream(name string, r io.Reader, size int64) error {
	if err := w.header(name, size); err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(w.tw, h), io.LimitReader(r, size))
	if err != nil {
		return err
	}
	if n != size {
		return fmt.Errorf("%s: the blob has %d bytes, its row says %d", name, n, size)
	}
	var probe [1]byte
	if m, _ := r.Read(probe[:]); m > 0 {
		return fmt.Errorf("%s: the blob is larger than its row says (%d bytes)", name, size)
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	w.chain.add(name, size, sum)
	return nil
}

// countingWriter counts and hashes what passes through.
type countingWriter struct {
	w io.Writer
	h hash.Hash
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.h.Write(p[:n])
	c.n += int64(n)
	return n, err
}

// Create writes an encrypted archive of the installation to w. The schema
// must match this binary. Blobs are copied after the snapshot, still
// encrypted; a blob that is gone by then (its engagement was purged in the
// meantime, or it was lost) is listed in Result.Missing and in end.json.
func Create(ctx context.Context, o Options, w io.Writer) (Result, error) {
	if o.DB == nil || o.Files == nil || o.Templates == nil || o.AuditKeys == nil || len(o.Recipients) == 0 {
		return Result{}, errors.New("backup: Create needs a database, both stores, the audit keys and recipients")
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if err := db.CheckSchema(ctx, o.DB); err != nil {
		return Result{}, fmt.Errorf("database schema: %w", err)
	}
	version, err := db.LatestVersion()
	if err != nil {
		return Result{}, err
	}

	out := &countingWriter{w: w, h: sha256.New()}
	enc, err := age.Encrypt(out, o.Recipients...)
	if err != nil {
		return Result{}, fmt.Errorf("starting encryption: %w", err)
	}
	res := Result{SchemaVersion: version}
	aw := &writer{tw: tar.NewWriter(enc), chain: newChain()}

	blobs, counts, err := snapshot(ctx, o, aw, &res)
	if err != nil {
		return Result{}, err
	}

	for _, b := range blobs {
		rc, err := b.store.Get(ctx, b.key)
		if errors.Is(err, storage.ErrNotFound) {
			res.Missing = append(res.Missing, b.name)
			continue
		}
		if err != nil {
			return Result{}, fmt.Errorf("reading %s: %w", b.name, err)
		}
		err = aw.stream(b.name, rc, b.size)
		_ = rc.Close()
		if err != nil {
			return Result{}, err
		}
		if b.store == o.Files {
			res.Files++
			res.FileBytes += b.size
		} else {
			res.Templates++
			res.TemplateBytes += b.size
		}
	}
	if len(res.Missing) > maxMissing {
		return Result{}, fmt.Errorf("%d blobs are missing from the storage (at most %d are tolerated); check the storage backend", len(res.Missing), maxMissing)
	}

	end := End{
		Format: Format, Members: aw.chain.members, Chain: aw.chain.hex(), Tables: counts,
		Files: res.Files, FileBytes: res.FileBytes, Templates: res.Templates, TemplateBytes: res.TemplateBytes,
		Missing: append([]string{}, res.Missing...),
	}
	input, err := end.macInput()
	if err != nil {
		return Result{}, err
	}
	end.MACKeyID, end.MAC = o.AuditKeys.DetailMAC(macPurpose, input)
	b, err := json.Marshal(end)
	if err != nil {
		return Result{}, err
	}
	if err := aw.header(memberEnd, int64(len(b))); err != nil {
		return Result{}, err
	}
	if _, err := aw.tw.Write(b); err != nil {
		return Result{}, err
	}
	if err := aw.tw.Close(); err != nil {
		return Result{}, err
	}
	if err := enc.Close(); err != nil {
		return Result{}, fmt.Errorf("finishing encryption: %w", err)
	}
	res.Chain = end.Chain
	res.ArchiveBytes = out.n
	copy(res.ArchiveSHA256[:], out.h.Sum(nil))
	res.FinishedAt = o.Now().UTC().Truncate(time.Microsecond)
	return res, nil
}

// snapshot writes the manifest and every table from one read-only
// REPEATABLE READ transaction and returns the blobs the rows refer to.
func snapshot(ctx context.Context, o Options, aw *writer, res *Result) ([]blobRef, []TableCount, error) {
	tx, err := o.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = tx.Rollback() }()

	// The first consistent read fixes the snapshot every later read sees.
	inst, err := store.New(tx).GetInstance(ctx)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return nil, nil, fmt.Errorf("reading the instance identity: %w", err)
	default:
		res.InstanceID = inst.ID.String()
	}
	// DATETIME(6) keeps microseconds; the recorded run must equal the result.
	res.SnapshotAt = o.Now().UTC().Truncate(time.Microsecond)
	aw.mtime = res.SnapshotAt.Truncate(time.Second)

	schema, err := readSchema(ctx, tx)
	if err != nil {
		return nil, nil, err
	}
	m := Manifest{
		Format: Format, SnapshotAt: res.SnapshotAt, InstanceID: res.InstanceID,
		PentmaxVersion: o.Version, SchemaVersion: res.SchemaVersion, KeyIDs: map[string][]string{},
	}
	for _, t := range schema {
		m.Tables = append(m.Tables, t.Table)
	}
	for _, kc := range keyColumns {
		ids, err := distinctKeyIDs(ctx, tx, kc)
		if err != nil {
			return nil, nil, err
		}
		for _, k := range ids {
			if !slices.Contains(m.KeyIDs[kc.ring], k) {
				m.KeyIDs[kc.ring] = append(m.KeyIDs[kc.ring], k)
			}
		}
	}
	for ring := range m.KeyIDs {
		slices.Sort(m.KeyIDs[ring])
	}
	mb, err := json.Marshal(m)
	if err != nil {
		return nil, nil, err
	}
	if err := aw.member(memberManifest, mb); err != nil {
		return nil, nil, err
	}

	var blobs []blobRef
	counts := make([]TableCount, 0, len(schema))
	for _, t := range schema {
		c, refs, err := dumpTable(ctx, tx, aw, t, o)
		if err != nil {
			return nil, nil, fmt.Errorf("table %s: %w", t.Name, err)
		}
		counts = append(counts, c)
		blobs = append(blobs, refs...)
		res.Rows += c.Rows
	}
	res.Tables = len(schema)
	return blobs, counts, tx.Commit()
}

// schemaTable is a copied table with its primary key.
type schemaTable struct {
	Table
	primaryKey []string
}

// readSchema lists the copied tables, their columns and primary keys, and
// refuses tables this binary has not classified.
func readSchema(ctx context.Context, q queryer) ([]schemaTable, error) {
	names, err := listTables(ctx, q)
	if err != nil {
		return nil, err
	}
	var out []schemaTable
	for _, name := range names {
		c, ok := tables[name]
		switch {
		case !ok:
			return nil, fmt.Errorf("table %s is not classified for backups; this binary does not know it", name)
		case c == excluded:
			continue
		}
		cols, err := listColumns(ctx, q, name)
		if err != nil {
			return nil, err
		}
		pk, err := primaryKey(ctx, q, name)
		if err != nil {
			return nil, err
		}
		if len(pk) == 0 {
			return nil, fmt.Errorf("table %s has no primary key", name)
		}
		out = append(out, schemaTable{Table: Table{Name: name, Columns: cols, Seeded: c == seeded}, primaryKey: pk})
	}
	for name, c := range tables {
		if c != excluded && !slices.ContainsFunc(out, func(t schemaTable) bool { return t.Name == name }) {
			return nil, fmt.Errorf("table %s is missing from the schema", name)
		}
	}
	return out, nil
}

// queryer is a pool, connection or transaction.
type queryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func listTables(ctx context.Context, q queryer) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT TABLE_NAME FROM information_schema.TABLES
WHERE TABLE_SCHEMA = DATABASE() AND TABLE_TYPE = 'BASE TABLE' ORDER BY TABLE_NAME`)
	if err != nil {
		return nil, fmt.Errorf("listing tables: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		if n == versionTable {
			continue
		}
		if !tableNamePattern.MatchString(n) {
			return nil, fmt.Errorf("unexpected table name %q", n)
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func listColumns(ctx context.Context, q queryer, table string) ([]Column, error) {
	rows, err := q.QueryContext(ctx, `SELECT COLUMN_NAME, DATA_TYPE, EXTRA FROM information_schema.COLUMNS
WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? ORDER BY ORDINAL_POSITION`, table)
	if err != nil {
		return nil, fmt.Errorf("listing the columns of %s: %w", table, err)
	}
	defer func() { _ = rows.Close() }()
	var out []Column
	for rows.Next() {
		var name, typ, extra string
		if err := rows.Scan(&name, &typ, &extra); err != nil {
			return nil, err
		}
		kind, ok := kindOf(typ)
		switch {
		case !ok:
			return nil, fmt.Errorf("column %s.%s has type %s, which backups do not support", table, name, typ)
		// DEFAULT_GENERATED (a CURRENT_TIMESTAMP default) is an ordinary
		// column; virtual and stored generated columns cannot be inserted.
		case containsFold(extra, "VIRTUAL GENERATED") || containsFold(extra, "STORED GENERATED"):
			return nil, fmt.Errorf("column %s.%s is generated, which backups do not support", table, name)
		case !tableNamePattern.MatchString(name):
			return nil, fmt.Errorf("unexpected column name %s.%q", table, name)
		}
		out = append(out, Column{Name: name, Type: typ, Kind: kind})
	}
	return out, rows.Err()
}

func primaryKey(ctx context.Context, q queryer, table string) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT COLUMN_NAME FROM information_schema.KEY_COLUMN_USAGE
WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND CONSTRAINT_NAME = 'PRIMARY' ORDER BY ORDINAL_POSITION`, table)
	if err != nil {
		return nil, fmt.Errorf("reading the primary key of %s: %w", table, err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func distinctKeyIDs(ctx context.Context, q queryer, kc keyColumn) ([]string, error) {
	// Table and column come from keyColumns, never from input; quote checks
	// them again.
	query := "SELECT DISTINCT " + quote(kc.column) + " FROM " + quote(kc.table) + " WHERE " + quote(kc.column) + " IS NOT NULL"
	rows, err := q.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("reading the %s key IDs of %s: %w", kc.ring, kc.table, err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// quote returns a backquoted identifier. Identifiers come from the
// information schema or fixed lists; anything outside the pattern is a
// programming error.
func quote(name string) string {
	if !tableNamePattern.MatchString(name) {
		panic("backup: unexpected identifier " + strconv.Quote(name))
	}
	return "`" + name + "`"
}

// selectList is the quoted, comma-separated column list of t.
func selectList(cols []Column) string {
	var b bytes.Buffer
	for i, c := range cols {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(quote(c.Name))
	}
	return b.String()
}

// dumpTable writes a table's rows in primary key order as gzip-compressed
// JSON Lines chunks, and returns the blobs its rows own.
func dumpTable(ctx context.Context, tx *sql.Tx, aw *writer, t schemaTable, o Options) (TableCount, []blobRef, error) {
	count := TableCount{Name: t.Name}
	order := make([]Column, len(t.primaryKey))
	for i, c := range t.primaryKey {
		order[i] = Column{Name: c}
	}
	query := "SELECT " + selectList(t.Columns) + " FROM " + quote(t.Name) + " ORDER BY " + selectList(order) //nolint:gosec // G202: identifiers from the information schema, checked by quote.
	rows, err := tx.QueryContext(ctx, query)
	if err != nil {
		return count, nil, err
	}
	defer func() { _ = rows.Close() }()

	bt, idIdx, sizeIdx := blobColumns(t)
	var refs []blobRef
	var chunk bytes.Buffer
	gz, _ := gzip.NewWriterLevel(&chunk, gzip.BestSpeed)
	raw := int64(0)
	flush := func() error {
		if err := gz.Close(); err != nil {
			return err
		}
		count.Chunks++
		name := fmt.Sprintf("%s%s/%06d.jsonl.gz", prefixDB, t.Name, count.Chunks)
		if err := aw.member(name, chunk.Bytes()); err != nil {
			return err
		}
		chunk.Reset()
		gz.Reset(&chunk)
		raw = 0
		return nil
	}

	vals := make([]any, len(t.Columns))
	ptrs := make([]any, len(t.Columns))
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	for rows.Next() {
		if err := rows.Scan(ptrs...); err != nil {
			return count, nil, err
		}
		line, err := encodeRow(t.Columns, vals)
		if err != nil {
			return count, nil, err
		}
		if _, err := gz.Write(line); err != nil {
			return count, nil, err
		}
		raw += int64(len(line))
		count.Rows++
		if bt != nil {
			ref, err := blobOf(*bt, vals[idIdx], vals[sizeIdx])
			if err != nil {
				return count, nil, err
			}
			if bt.prefix == prefixFiles {
				ref.store = o.Files
			} else {
				ref.store = o.Templates
			}
			refs = append(refs, ref)
		}
		if raw >= chunkBytes {
			if err := flush(); err != nil {
				return count, nil, err
			}
		}
	}
	if err := rows.Err(); err != nil {
		return count, nil, err
	}
	if raw > 0 {
		if err := flush(); err != nil {
			return count, nil, err
		}
	}
	return count, refs, nil
}

// blobColumns returns the blob description of t, if its rows own blobs,
// with the positions of the ID and size columns.
func blobColumns(t schemaTable) (*blobTable, int, int) {
	for i := range blobTables {
		bt := &blobTables[i]
		if bt.table != t.Name {
			continue
		}
		idIdx, sizeIdx := -1, -1
		for j, c := range t.Columns {
			switch c.Name {
			case bt.idCol:
				idIdx = j
			case bt.sizeCol:
				sizeIdx = j
			}
		}
		if idIdx < 0 || sizeIdx < 0 {
			panic("backup: blob table " + bt.table + " lacks its ID or size column")
		}
		return bt, idIdx, sizeIdx
	}
	return nil, 0, 0
}

// blobOf builds the reference to a row's blob.
func blobOf(bt blobTable, idVal, sizeVal any) (blobRef, error) {
	rawID, ok := idVal.([]byte)
	if !ok || len(rawID) != 16 {
		return blobRef{}, fmt.Errorf("%s: unexpected row ID", bt.table)
	}
	n, err := strconv.ParseInt(string(asBytes(sizeVal)), 10, 64)
	if err != nil || n < 0 {
		return blobRef{}, fmt.Errorf("%s: unexpected size %v", bt.table, sizeVal)
	}
	key := hex.EncodeToString(rawID)
	size := n
	if bt.prefix == prefixFiles {
		size = storage.CiphertextSize(n)
	}
	return blobRef{name: bt.prefix + key, key: key, size: size}, nil
}

// asBytes returns the text form of a scanned value.
func asBytes(v any) []byte {
	switch x := v.(type) {
	case []byte:
		return x
	case string:
		return []byte(x)
	case int64:
		return strconv.AppendInt(nil, x, 10)
	case uint64:
		return strconv.AppendUint(nil, x, 10)
	}
	return nil
}

// encodeRow encodes one row as a JSON array line: null, or a string per
// the column's kind.
func encodeRow(cols []Column, vals []any) ([]byte, error) {
	out := make([]*string, len(vals))
	for i, v := range vals {
		if v == nil {
			continue
		}
		var s string
		switch cols[i].Kind {
		case kindBinary:
			b, ok := v.([]byte)
			if !ok {
				return nil, fmt.Errorf("column %s: unexpected %T for a binary column", cols[i].Name, v)
			}
			s = base64.StdEncoding.EncodeToString(b)
		case kindDateTime, kindDate:
			layout := layoutDateTime
			if cols[i].Kind == kindDate {
				layout = layoutDate
			}
			switch x := v.(type) {
			case time.Time:
				s = x.UTC().Format(layout)
			case []byte:
				if _, err := time.Parse(layout, string(x)); err != nil {
					return nil, fmt.Errorf("column %s: unexpected time %q", cols[i].Name, x)
				}
				s = string(x)
			default:
				return nil, fmt.Errorf("column %s: unexpected %T for a time column", cols[i].Name, v)
			}
		default:
			b := asBytes(v)
			if b == nil || !utf8.Valid(b) {
				return nil, fmt.Errorf("column %s: unexpected %T or invalid UTF-8 for a text column", cols[i].Name, v)
			}
			s = string(b)
		}
		out[i] = &s
	}
	line, err := json.Marshal(out)
	if err != nil {
		return nil, err
	}
	return append(line, '\n'), nil
}

func containsFold(s, sub string) bool {
	return bytes.Contains(bytes.ToUpper([]byte(s)), []byte(sub))
}
