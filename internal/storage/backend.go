package storage

import (
	"context"
	"errors"
	"io"
	"regexp"
	"time"
)

// ErrNotFound means the backend has no blob under the key.
var ErrNotFound = errors.New("storage: blob not found")

// keyPattern is the only accepted blob name: the 32 hex digits of a
// server-generated file ID. Nothing a user sends ever becomes part of a
// path or object name, which rules out path traversal by construction; the
// backends check it again before every operation.
var keyPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

// ValidKey reports whether key is an acceptable blob name.
func ValidKey(key string) bool { return keyPattern.MatchString(key) }

// Object is a blob listed by a backend.
type Object struct {
	Key     string
	ModTime time.Time
}

// Backend stores opaque, already encrypted blobs.
type Backend interface {
	// Put stores exactly size bytes from r under key. It fails if r yields
	// fewer or more bytes, and never leaves a partial blob behind.
	Put(ctx context.Context, key string, r io.Reader, size int64) error
	// Get opens the blob under key; ErrNotFound if there is none.
	Get(ctx context.Context, key string) (io.ReadCloser, error)
	// Delete removes the blob under key; a missing blob is not an error.
	Delete(ctx context.Context, key string) error
	// List calls fn for every blob. It also removes leftovers of
	// interrupted writes older than olderThan, where the backend has any.
	List(ctx context.Context, olderThan time.Time, fn func(Object) error) error
	// Check verifies that the backend is reachable and usable.
	Check(ctx context.Context) error
	// Name identifies the backend kind in logs.
	Name() string
}

var errInvalidKey = errors.New("storage: invalid blob key")

// exactReader yields exactly size bytes of r and fails if r has fewer or
// more.
type exactReader struct {
	r    io.Reader
	left int64
}

var errSizeMismatch = errors.New("storage: blob size does not match")

func (e *exactReader) Read(p []byte) (int, error) {
	if e.left == 0 {
		// Probe for surplus data.
		var one [1]byte
		n, err := e.r.Read(one[:])
		if n > 0 {
			return 0, errSizeMismatch
		}
		if errors.Is(err, io.EOF) {
			return 0, io.EOF
		}
		if err == nil {
			return 0, nil
		}
		return 0, err
	}
	if int64(len(p)) > e.left {
		p = p[:e.left]
	}
	n, err := e.r.Read(p)
	e.left -= int64(n)
	if errors.Is(err, io.EOF) {
		if e.left > 0 {
			return n, errSizeMismatch
		}
		if n > 0 {
			return n, nil
		}
		return 0, io.EOF
	}
	return n, err
}
