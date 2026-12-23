// Package vulnatrix reads a release of Vulnatrix, the open library of
// CWE-bound finding texts, and maps its findings to the library templates of
// Pentmax.
//
// All three files come from an upload and none is trusted:
//   - SHA256SUMS must list both JSON files with their hashes. That finds
//     damaged and mixed files, not a forged set: whether the release is
//     genuine is shown only by its signature, which the admin checks with
//     cosign (VerifyCommand) outside Pentmax.
//   - The dataset is validated with the schema of its own release, and the
//     schema is an uploaded file as well. It is refused when it loads anything
//     or could make the validation expensive, and every field Pentmax uses is
//     checked again here, whatever the schema says.
//   - Plain text of the dataset is escaped where it becomes Markdown.
//
// Parse does not touch the database; the finding library decides what a
// release changes (library.PreviewVulnatrix, library.ImportVulnatrix).
package vulnatrix

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
)

// The names of the files in a release. SHA256SUMS lists the first two.
const (
	DatasetFile   = "vulnatrix.json"
	SchemaFile    = "vulnatrix.schema.json"
	ChecksumsFile = "SHA256SUMS"
)

// Limits on a release, far above the real ones (v0.1.0: 219 kB with 56
// findings, a schema of 7 kB and 15 checksums).
const (
	MaxDataset   = 4 << 20
	MaxSchema    = 128 << 10
	MaxChecksums = 64 << 10
	// MaxFindings bounds the findings of a dataset; it equals the largest
	// number of templates in the library.
	MaxFindings = 2000
)

// The identity a genuine release is signed with: Vulnatrix's release workflow
// at the tag of the version. Constants, so that nothing uploaded can name
// another signer.
const (
	signerIdentity = "https://github.com/synt0x-lab/vulnatrix/.github/workflows/release.yml@refs/tags/v"
	signerIssuer   = "https://token.actions.githubusercontent.com"
)

// Files are the uploaded files of a release.
type Files struct {
	Dataset, Schema, Checksums []byte
}

// Reasons of a FileError (stable, part of the API).
const (
	ReasonEmpty    = "empty"
	ReasonTooLarge = "too_large"
	// ReasonMalformed: not JSON, or a SHA256SUMS line of another form.
	ReasonMalformed = "malformed"
	// ReasonNotListed: SHA256SUMS has no line for the file.
	ReasonNotListed = "not_listed"
	// ReasonMismatch: the file has another hash than its line says.
	ReasonMismatch = "mismatch"
	// ReasonUnsupportedSchema: the schema version is not 1.x, or the schema
	// uses something Pentmax does not run (see checkSchema).
	ReasonUnsupportedSchema = "unsupported_schema"
	// ReasonSchemaViolation: the dataset does not follow its own schema.
	ReasonSchemaViolation = "schema_violation"
	// ReasonInvalid: a field Pentmax uses is missing or not usable.
	ReasonInvalid = "invalid"
	// ReasonDuplicate: two findings with one ID.
	ReasonDuplicate = "duplicate"
	ReasonTooMany   = "too_many"
)

// FileError refuses a file of the release.
type FileError struct {
	// File is one of the file names above.
	File   string
	Reason string
	// Path is the place in the file ("findings[3].title" or "line 4"), empty
	// for the file as a whole. It never quotes the file.
	Path string
}

func (e *FileError) Error() string {
	if e.Path == "" {
		return fmt.Sprintf("vulnatrix release: %s: %s", e.File, e.Reason)
	}
	return fmt.Sprintf("vulnatrix release: %s: %s: %s", e.File, e.Path, e.Reason)
}

// checkFiles checks the sizes of the files and the hashes of the JSON files.
func checkFiles(f Files) error {
	for _, c := range []struct {
		name string
		data []byte
		most int
	}{
		{ChecksumsFile, f.Checksums, MaxChecksums},
		{DatasetFile, f.Dataset, MaxDataset},
		{SchemaFile, f.Schema, MaxSchema},
	} {
		switch {
		case len(c.data) == 0:
			return &FileError{File: c.name, Reason: ReasonEmpty}
		case len(c.data) > c.most:
			return &FileError{File: c.name, Reason: ReasonTooLarge}
		}
	}
	sums, err := parseChecksums(f.Checksums)
	if err != nil {
		return err
	}
	for _, c := range []struct {
		name string
		data []byte
	}{{DatasetFile, f.Dataset}, {SchemaFile, f.Schema}} {
		want, ok := sums[c.name]
		if !ok {
			return &FileError{File: c.name, Reason: ReasonNotListed}
		}
		if got := sha256.Sum256(c.data); got != want {
			return &FileError{File: c.name, Reason: ReasonMismatch}
		}
	}
	return nil
}

// checksumLine is a line of sha256sum: the hash, a space, a space or an
// asterisk (binary mode), and the file name.
var checksumLine = regexp.MustCompile(`\A([0-9a-f]{64}) [ *]([A-Za-z0-9._-]{1,200})\z`)

// parseChecksums reads SHA256SUMS strictly: a line of another form or a
// second line for a file refuses all of it.
func parseChecksums(b []byte) (map[string][sha256.Size]byte, error) {
	out := map[string][sha256.Size]byte{}
	n := 0
	for line := range bytes.Lines(b) {
		n++
		at := fmt.Sprintf("line %d", n)
		m := checksumLine.FindSubmatch(bytes.TrimSuffix(line, []byte("\n")))
		if m == nil {
			return nil, &FileError{File: ChecksumsFile, Reason: ReasonMalformed, Path: at}
		}
		name := string(m[2])
		if _, ok := out[name]; ok {
			return nil, &FileError{File: ChecksumsFile, Reason: ReasonDuplicate, Path: at}
		}
		var sum [sha256.Size]byte
		if _, err := hex.Decode(sum[:], m[1]); err != nil {
			return nil, &FileError{File: ChecksumsFile, Reason: ReasonMalformed, Path: at}
		}
		out[name] = sum
	}
	return out, nil
}

// VerifyCommand is the command that checks the signature of a release's
// SHA256SUMS, to be run where the downloaded files are. version must be valid
// (ValidVersion): it is the only part that comes from an upload.
func VerifyCommand(version string) (string, error) {
	if !ValidVersion(version) {
		return "", fmt.Errorf("vulnatrix: not a release version: %q", version)
	}
	return strings.Join([]string{
		"cosign verify-blob " + ChecksumsFile,
		"--bundle " + ChecksumsFile + ".sigstore.json",
		"--certificate-identity " + signerIdentity + version,
		"--certificate-oidc-issuer " + signerIssuer,
	}, " \\\n  "), nil
}
