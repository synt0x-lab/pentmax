package storage

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
	"time"
)

const (
	// tmpDir holds blobs being written; they are renamed into place only
	// once complete.
	tmpDir = ".tmp"
	// checkName is written and removed by Check.
	checkName = ".check"
)

// Volume stores blobs in a local directory. All file system access goes
// through an os.Root, so no name can resolve outside the directory, not
// even through symbolic links planted in it. Blobs are spread over 256
// subdirectories by the last two hex digits of their key (the random part
// of a UUIDv7).
type Volume struct {
	dir  string
	root *os.Root
}

// OpenVolume opens (and creates, mode 0700) the directory dir.
func OpenVolume(dir string) (*Volume, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("storage: creating %s: %w", dir, err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("storage: opening %s: %w", dir, err)
	}
	if err := root.MkdirAll(tmpDir, 0o700); err != nil {
		_ = root.Close()
		return nil, fmt.Errorf("storage: creating %s: %w", path.Join(dir, tmpDir), err)
	}
	return &Volume{dir: dir, root: root}, nil
}

// Close releases the directory.
func (v *Volume) Close() error { return v.root.Close() }

// Name implements Backend.
func (*Volume) Name() string { return "volume" }

func blobPath(key string) string { return path.Join(key[len(key)-2:], key) }

// Put implements Backend: the blob is written to a temporary file, synced
// and renamed into place, so readers never see a partial blob.
func (v *Volume) Put(ctx context.Context, key string, r io.Reader, size int64) (err error) {
	if !ValidKey(key) {
		return errInvalidKey
	}
	name := path.Join(tmpDir, rand.Text())
	f, err := v.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("storage: creating blob: %w", err)
	}
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = v.root.Remove(name)
		}
	}()
	if _, err = io.Copy(f, &ctxReader{ctx: ctx, r: &exactReader{r: r, left: size}}); err != nil {
		return fmt.Errorf("storage: writing blob: %w", err)
	}
	if err = f.Sync(); err != nil {
		return fmt.Errorf("storage: syncing blob: %w", err)
	}
	if err = f.Close(); err != nil {
		return fmt.Errorf("storage: closing blob: %w", err)
	}
	final := blobPath(key)
	if err = v.root.MkdirAll(path.Dir(final), 0o700); err != nil {
		return fmt.Errorf("storage: creating blob directory: %w", err)
	}
	if _, serr := v.root.Stat(final); serr == nil {
		return errors.New("storage: blob already exists")
	}
	if err = v.root.Rename(name, final); err != nil {
		return fmt.Errorf("storage: storing blob: %w", err)
	}
	v.syncDir(path.Dir(final))
	return nil
}

// syncDir makes a rename durable. Not every platform can sync directories
// (Windows cannot); the blob itself is already synced.
func (v *Volume) syncDir(dir string) {
	d, err := v.root.Open(dir)
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}

// Get implements Backend.
func (v *Volume) Get(_ context.Context, key string) (io.ReadCloser, error) {
	if !ValidKey(key) {
		return nil, errInvalidKey
	}
	f, err := v.root.Open(blobPath(key))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("storage: opening blob: %w", err)
	}
	return f, nil
}

// Delete implements Backend.
func (v *Volume) Delete(_ context.Context, key string) error {
	if !ValidKey(key) {
		return errInvalidKey
	}
	err := v.root.Remove(blobPath(key))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("storage: deleting blob: %w", err)
	}
	return nil
}

// List implements Backend. Temporary files of interrupted writes older
// than olderThan are removed; names that are not blob keys are skipped.
func (v *Volume) List(ctx context.Context, olderThan time.Time, fn func(Object) error) error {
	fsys := v.root.FS()
	if tmps, err := fs.ReadDir(fsys, tmpDir); err == nil {
		for _, e := range tmps {
			if info, err := e.Info(); err == nil && e.Type().IsRegular() && info.ModTime().Before(olderThan) {
				_ = v.root.Remove(path.Join(tmpDir, e.Name()))
			}
		}
	}
	dirs, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return fmt.Errorf("storage: listing: %w", err)
	}
	for _, d := range dirs {
		if !d.IsDir() || len(d.Name()) != 2 || strings.Trim(d.Name(), "0123456789abcdef") != "" {
			continue
		}
		entries, err := fs.ReadDir(fsys, d.Name())
		if err != nil {
			return fmt.Errorf("storage: listing: %w", err)
		}
		for _, e := range entries {
			if err := ctx.Err(); err != nil {
				return err
			}
			if !e.Type().IsRegular() || !ValidKey(e.Name()) || !strings.HasSuffix(e.Name(), d.Name()) {
				continue
			}
			info, err := e.Info()
			if err != nil {
				continue // removed meanwhile
			}
			if err := fn(Object{Key: e.Name(), ModTime: info.ModTime()}); err != nil {
				return err
			}
		}
	}
	return nil
}

// Check implements Backend: the directory must be writable.
func (v *Volume) Check(context.Context) error {
	name := path.Join(tmpDir, checkName)
	f, err := v.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("storage: %s is not writable: %w", v.dir, err)
	}
	_ = f.Close()
	return v.root.Remove(name)
}

// ctxReader stops a copy when ctx ends.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c *ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}
