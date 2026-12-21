//go:build integration

// Package storagetest runs an S3-compatible server (Versity S3 Gateway,
// posix backend) in a container for integration tests of the S3 storage
// backend. Requires a running Docker daemon.
package storagetest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/synt0x-lab/pentmax/internal/config"
)

// Image is the S3 gateway used by the tests, pinned by digest (v1.10.0).
// MinIO no longer publishes container images; the gateway is a small,
// Apache-2.0 licensed S3 server that stores objects as plain files.
const Image = "versity/versitygw:v1.10.0@sha256:89cad13cc981986ee284cbafea4613f9533ce6fd5f37a2c96c4c4fb8adb3a316"

const (
	startupTimeout = 2 * time.Minute
	// Test-only credentials of the throw-away container.
	accessKey = "pentmax-test"
	secretKey = "Tq7Wm2Xr9Lb4Nv6Hc8Kd3Pz5" //nolint:gosec // G101: test fixture. gitleaks:allow
	// Bucket exists from the start; buckets are directories of the gateway.
	Bucket = "pentmax-test"
	gwRoot = "/tmp/gw"
)

// Server is a running S3 gateway.
type Server struct {
	container testcontainers.Container
	endpoint  string
}

// Start runs the gateway with the bucket Bucket.
func Start(ctx context.Context) (*Server, error) {
	c, err := testcontainers.Run(ctx, Image,
		testcontainers.WithExposedPorts("7070/tcp"),
		testcontainers.WithEnv(map[string]string{"ROOT_ACCESS_KEY_ID": accessKey, "ROOT_SECRET_ACCESS_KEY": secretKey}),
		testcontainers.WithEntrypoint("sh", "-c", "mkdir -p "+gwRoot+"/"+Bucket+" && exec versitygw posix "+gwRoot),
		testcontainers.WithWaitStrategyAndDeadline(startupTimeout,
			wait.ForListeningPort("7070/tcp").WithStartupTimeout(startupTimeout),
		),
	)
	if err != nil {
		if c != nil {
			_ = testcontainers.TerminateContainer(c)
		}
		return nil, err
	}
	host, err := c.Host(ctx)
	if err != nil {
		return nil, err
	}
	port, err := c.MappedPort(ctx, "7070/tcp")
	if err != nil {
		return nil, err
	}
	return &Server{container: c, endpoint: fmt.Sprintf("http://%s:%s", host, port.Port())}, nil
}

// Config returns a valid backend configuration with a random prefix, so
// that tests sharing the server do not see each other's objects.
func (s *Server) Config() config.StorageS3Config {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return config.StorageS3Config{
		Endpoint: s.endpoint, Region: "us-east-1", Bucket: Bucket, Prefix: "t" + hex.EncodeToString(b) + "/",
		PathStyle: true, AllowHTTP: true, AccessKeyID: accessKey, SecretAccessKey: config.NewSecret(secretKey),
	}
}

// WrongSecret returns credentials the server rejects.
func WrongSecret() config.Secret { return config.NewSecret("Xk3Vb8Nq2Lr7Wt5Hm9Pz4Cd6") } // gitleaks:allow

// Terminate stops and removes the container.
func (s *Server) Terminate(ctx context.Context) error {
	return testcontainers.TerminateContainer(s.container, testcontainers.StopContext(ctx))
}
