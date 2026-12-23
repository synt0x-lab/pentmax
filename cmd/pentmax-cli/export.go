package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"

	"github.com/synt0x-lab/pentmax/internal/api/internalclient"
)

// exportFlags are the flags of findings export.
type exportFlags struct {
	drafts bool
	output string
}

func newExportFlags(fs *flag.FlagSet) func(*cli) error {
	f := &exportFlags{}
	fs.BoolVar(&f.drafts, "drafts", false, "")
	fs.StringVar(&f.output, "output", "", "")
	return func(c *cli) error {
		c.export = f
		return nil
	}
}

func exportFindings(ctx context.Context, c *cli, args []string) error {
	v, err := ids(args)
	if err != nil {
		return err
	}
	ctx, cancel := withTimeout(ctx)
	defer cancel()
	// Read as bytes: the generated client would parse the file as JSON.
	resp, err := c.api.ExportFindingsSarif(ctx, v[0], &internalclient.ExportFindingsSarifParams{IncludeDrafts: &c.export.drafts})
	if err != nil {
		return fmt.Errorf("request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("reading the file: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return problemError(resp.StatusCode, body)
	}
	// The bytes as they came: their SHA-256 is in the server's audit log.
	if c.export.output == "" {
		_, err = c.out.Write(body)
		return err
	}
	if err := writePrivate(c.export.output, body); err != nil {
		return err
	}
	_, err = fmt.Fprintf(c.errOut, "Wrote %s. It holds client data.\n", c.export.output)
	return err
}

// writePrivate writes a file that only its owner can read, whole or not at
// all; an existing one is replaced.
func writePrivate(path string, content []byte) (err error) {
	f, err := os.CreateTemp(filepath.Dir(path), ".pentmax-*") // mode 0600
	if err != nil {
		return fmt.Errorf("-output: %w", err)
	}
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(f.Name())
			err = fmt.Errorf("-output: %w", err)
		}
	}()
	if _, err = f.Write(content); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
