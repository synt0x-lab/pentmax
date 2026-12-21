package db

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/synt0x-lab/pentmax/internal/config"
)

const maxCAFileBytes = 1 << 20 // 1 MiB

// tlsConfig returns the TLS configuration for the database connection, or
// nil when TLS is disabled. In verify mode the server certificate chain and
// host name are always verified; there is deliberately no skip-verify mode.
func tlsConfig(cfg config.Database) (*tls.Config, error) {
	switch cfg.TLS {
	case config.DatabaseTLSDisabled:
		return nil, nil //nolint:nilnil // nil means "no TLS" to the driver.
	case config.DatabaseTLSVerify:
	default:
		return nil, fmt.Errorf("unknown database TLS mode %q", cfg.TLS)
	}

	tc := &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: cfg.Host,
	}
	if cfg.TLSCAFile != "" {
		pem, err := readLimited(cfg.TLSCAFile, maxCAFileBytes)
		if err != nil {
			return nil, fmt.Errorf("database.tls_ca_file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("database.tls_ca_file: %s contains no PEM certificates", cfg.TLSCAFile)
		}
		tc.RootCAs = pool
	}
	return tc, nil
}

func readLimited(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: operator-provided configuration path.
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errors.New(path + " is too large")
	}
	return b, nil
}
