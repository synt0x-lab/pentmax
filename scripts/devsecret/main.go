// Command devsecret creates random secret files.
//
//	go run ./scripts/devsecret [-container] [-empty] FILE...
//
// Each FILE that does not exist yet is created with 32 random bytes,
// base64url-encoded; with -empty, as an empty placeholder for a secret the
// operator supplies (the SMTP password). Existing files are never overwritten. Parent
// directories are created with mode 0700.
//
// Files are 0600 by default. With -container they are 0644 so that Docker
// Compose file secrets (plain bind mounts; Compose ignores uid/mode for them)
// are readable by the non-root container users; the 0700 parent directory
// still keeps other host users out. Used by `task dev:secrets` and
// `task prod:secrets`; operators may manage secrets any other way.
package main

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

const secretBytes = 32

func main() {
	container := flag.Bool("container", false, "create files 0644 (for Compose secrets) instead of 0600")
	empty := flag.Bool("empty", false, "create empty placeholders instead of random secrets")
	flag.Usage = func() {
		_, _ = fmt.Fprintln(os.Stderr, "usage: devsecret [-container] [-empty] FILE...")
	}
	flag.Parse()
	if flag.NArg() == 0 {
		flag.Usage()
		os.Exit(2)
	}
	mode := fs.FileMode(0o600)
	if *container {
		mode = 0o644
	}
	for _, path := range flag.Args() {
		created, err := ensureSecret(path, mode, *empty)
		if err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "devsecret: %v\n", err)
			os.Exit(1)
		}
		if created {
			_, _ = fmt.Println("created", path)
		} else {
			_, _ = fmt.Println("kept existing", path)
		}
	}
}

// ensureSecret creates path with a random secret unless it already exists.
func ensureSecret(path string, mode fs.FileMode, empty bool) (bool, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return false, err
	}

	buf := make([]byte, secretBytes)
	_, _ = rand.Read(buf) // crypto/rand.Read never returns an error (Go ≥ 1.24)
	value := base64.RawURLEncoding.EncodeToString(buf) + "\n"
	if empty {
		value = ""
	}

	// O_EXCL: never overwrite an existing secret.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode) //nolint:gosec // G304: developer-provided path.
	if errors.Is(err, fs.ErrExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if _, err := f.WriteString(value); err != nil {
		_ = f.Close()
		return false, err
	}
	// The umask may have narrowed the mode; set it explicitly.
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		return false, err
	}
	return true, f.Close()
}
