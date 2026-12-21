// Package backup writes and restores encrypted backups of a Pentmax
// installation: one archive holds a consistent snapshot of
// the database, the blobs of the stored files and the report template
// versions.
//
// An archive is an age file (encrypted to the configured recipients) that
// contains a tar stream:
//
//	manifest.json                  format, snapshot time, schema version,
//	                               tables with their columns, key IDs in use
//	db/<table>/<n>.jsonl.gz        rows as JSON arrays, in primary key order
//	files/<id>                     attachment blobs, still encrypted
//	templates/<id>                 report template versions
//	end.json                       counts, the member digest chain and its MAC
//
// The digest chain covers every member before end.json in order; end.json
// carries an HMAC of the chain under the audit key ring. age alone does not
// authenticate the sender (anyone with a public key can encrypt), so the
// MAC is what proves that an archive was made by this installation.
package backup

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"filippo.io/age"
)

// Format identifies the archive layout; a reader refuses any other value.
const Format = "pentmax-backup/1"

// Member names.
const (
	memberManifest = "manifest.json"
	memberEnd      = "end.json"
	prefixDB       = "db/"
)

// Limits a reader enforces before the MAC has been checked: an archive
// that is not authentic yet must not be able to exhaust memory.
const (
	maxManifestBytes = 1 << 20
	maxEndBytes      = 4 << 20
	// maxLineBytes bounds one encoded row. The largest columns are
	// MEDIUMTEXT/MEDIUMBLOB (16 MiB); base64 and JSON escaping stay well
	// below this.
	maxLineBytes = 64 << 20
	// maxChunkBytes bounds one compressed table chunk; chunks are cut at
	// chunkBytes of uncompressed rows, so only a single large row makes one
	// bigger.
	maxChunkBytes = 96 << 20
	// chunkBytes is where a writer starts a new chunk.
	chunkBytes = 4 << 20
	// maxMissing bounds the list of missing blobs in end.json.
	maxMissing = 10000
)

// macPurpose separates the archive MAC from every other detail MAC of the
// audit key ring.
const macPurpose = "backup.archive"

// chainDomain starts the member digest chain.
const chainDomain = "pentmax-backup-chain-v1\x00"

var (
	tableNamePattern  = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	chunkNamePattern  = regexp.MustCompile(`^db/([a-z][a-z0-9_]{0,63})/([0-9]{6})\.jsonl\.gz$`)
	blobNamePattern   = regexp.MustCompile(`^(files|templates)/([0-9a-f]{32})$`)
	errFormat         = errors.New("not a pentmax backup archive or a damaged one")
	errAuthentication = errors.New("the archive's MAC does not verify: it was not made by this installation (with these audit keys) or it was altered")
)

// IsArchiveError reports whether err means that the archive itself is at
// fault: not decryptable with the identity, damaged, forged, or changed
// while it was read.
func IsArchiveError(err error) bool {
	var ce *ChangedError
	var nm *age.NoIdentityMatchError
	return errors.Is(err, errFormat) || errors.Is(err, errAuthentication) || errors.As(err, &ce) || errors.As(err, &nm)
}

// Column kinds: how a value is encoded in a row.
const (
	kindText     = "text"     // UTF-8 string as is
	kindBinary   = "binary"   // standard base64
	kindDateTime = "datetime" // "2006-01-02 15:04:05.000000", UTC
	kindDate     = "date"     // "2006-01-02"
)

// kindOf maps a MySQL DATA_TYPE to a column kind. Types the schema does not
// use are refused rather than guessed, because a lossy round trip (floating
// point, bit fields) would go unnoticed.
func kindOf(dataType string) (string, bool) {
	switch strings.ToLower(dataType) {
	case "char", "varchar", "tinytext", "text", "mediumtext", "longtext", "enum", "json",
		"tinyint", "smallint", "mediumint", "int", "bigint", "decimal":
		return kindText, true
	case "binary", "varbinary", "tinyblob", "blob", "mediumblob", "longblob":
		return kindBinary, true
	case "datetime", "timestamp":
		return kindDateTime, true
	case "date":
		return kindDate, true
	}
	return "", false
}

// Time layouts of the datetime and date kinds.
const (
	layoutDateTime = "2006-01-02 15:04:05.000000"
	layoutDate     = time.DateOnly
)

// Column describes one column of a copied table.
type Column struct {
	Name string `json:"name"`
	// Type is MySQL's DATA_TYPE, compared with the restore target.
	Type string `json:"type"`
	Kind string `json:"kind"`
}

// Table describes a copied table.
type Table struct {
	Name    string   `json:"name"`
	Columns []Column `json:"columns"`
	// Seeded tables are restored with an upsert (see class seeded).
	Seeded bool `json:"seeded,omitempty"`
}

// Manifest is the first member of an archive.
type Manifest struct {
	Format string `json:"format"`
	// SnapshotAt is when the database snapshot was taken.
	SnapshotAt time.Time `json:"snapshot_at"`
	// InstanceID is the installation's identity; empty when the server has
	// never started (no identity yet).
	InstanceID     string  `json:"instance_id,omitempty"`
	PentmaxVersion string  `json:"pentmax_version"`
	SchemaVersion  int64   `json:"schema_version"`
	Tables         []Table `json:"tables"`
	// KeyIDs lists, per key ring, the key IDs the copied rows refer to.
	KeyIDs map[string][]string `json:"key_ids"`
}

// TableCount is the number of rows and chunks of a table in an archive.
type TableCount struct {
	Name   string `json:"name"`
	Rows   int64  `json:"rows"`
	Chunks int    `json:"chunks"`
}

// End is the last member of an archive.
type End struct {
	Format  string       `json:"format"`
	Members int          `json:"members"`
	Chain   string       `json:"chain"`
	Tables  []TableCount `json:"tables"`
	// Files and FileBytes count the attachment blobs in the archive,
	// Templates and TemplateBytes the report template versions.
	Files         int   `json:"files"`
	FileBytes     int64 `json:"file_bytes"`
	Templates     int   `json:"templates"`
	TemplateBytes int64 `json:"template_bytes"`
	// Missing are blob names (members without their directory, e.g.
	// "files/<id>") whose rows the snapshot holds but whose blobs were gone
	// when they were copied.
	Missing []string `json:"missing"`
	// MACKeyID and MAC authenticate everything above (see seal).
	MACKeyID string `json:"mac_key_id"`
	MAC      string `json:"mac"`
}

// macInput is the canonical form the MAC covers: End without its MAC.
func (e End) macInput() ([]byte, error) {
	e.MACKeyID, e.MAC = "", ""
	return json.Marshal(e)
}

// chain accumulates the digests of the members in archive order.
type chain struct {
	sum     [32]byte
	members int
}

func newChain() *chain {
	return &chain{sum: sha256.Sum256([]byte(chainDomain))}
}

// add folds one member into the chain: its name, size and SHA-256.
func (c *chain) add(name string, size int64, digest [32]byte) {
	h := sha256.New()
	h.Write(c.sum[:])
	h.Write([]byte(name))
	h.Write([]byte{0})
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(size)) //nolint:gosec // G115: sizes are never negative.
	h.Write(n[:])
	h.Write(digest[:])
	copy(c.sum[:], h.Sum(nil))
	c.members++
}

func (c *chain) hex() string { return hex.EncodeToString(c.sum[:]) }

// memberDigest is what pass one of a restore remembers of each member, so
// that pass two can refuse a member that changed in between.
type memberDigest struct {
	name   string
	size   int64
	digest [32]byte
}

// checkManifest validates a manifest read from an archive.
func checkManifest(m *Manifest) error {
	if m.Format != Format {
		return fmt.Errorf("%w: format %q, expected %q", errFormat, m.Format, Format)
	}
	if m.SchemaVersion <= 0 || m.SnapshotAt.IsZero() {
		return fmt.Errorf("%w: manifest without schema version or snapshot time", errFormat)
	}
	seen := map[string]bool{}
	for _, t := range m.Tables {
		if !tableNamePattern.MatchString(t.Name) || seen[t.Name] || len(t.Columns) == 0 || len(t.Columns) > 256 {
			return fmt.Errorf("%w: invalid table %q in the manifest", errFormat, t.Name)
		}
		seen[t.Name] = true
		cols := map[string]bool{}
		for _, c := range t.Columns {
			k, ok := kindOf(c.Type)
			if !ok || k != c.Kind || !tableNamePattern.MatchString(c.Name) || cols[c.Name] {
				return fmt.Errorf("%w: invalid column %q of table %s", errFormat, c.Name, t.Name)
			}
			cols[c.Name] = true
		}
	}
	for ring, ids := range m.KeyIDs {
		switch ring {
		case RingAudit, RingStorage, RingMFA, RingVault:
		default:
			return fmt.Errorf("%w: unknown key ring %q", errFormat, ring)
		}
		if len(ids) > 64 {
			return fmt.Errorf("%w: too many %s key IDs", errFormat, ring)
		}
	}
	return nil
}
