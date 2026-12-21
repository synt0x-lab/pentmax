package storage

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"

	"github.com/synt0x-lab/pentmax/internal/config"
)

const (
	s3DialTimeout           = 10 * time.Second
	s3ResponseHeaderTimeout = time.Minute
	maxCAFileBytes          = 1 << 20
)

// S3 stores blobs in an S3-compatible bucket, flat under the configured
// prefix. The client is built from explicit settings only: no AWS
// environment variables, shared configuration files, instance metadata or
// proxies are consulted.
type S3 struct {
	client *s3.Client
	bucket string
	prefix string
}

// OpenS3 builds the S3 backend from its configuration (validated by the
// config package).
func OpenS3(cfg config.StorageS3Config) (*S3, error) {
	var roots *x509.CertPool
	if cfg.CAFile != "" {
		pem, err := readLimited(cfg.CAFile, maxCAFileBytes)
		if err != nil {
			return nil, fmt.Errorf("storage: reading storage.s3.ca_file: %w", err)
		}
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(pem) {
			return nil, errors.New("storage: storage.s3.ca_file contains no PEM certificate")
		}
	}
	httpClient := awshttp.NewBuildableClient().
		WithDialerOptions(func(d *net.Dialer) { d.Timeout = s3DialTimeout }).
		WithTransportOptions(func(tr *http.Transport) {
			tr.Proxy = nil
			tr.ResponseHeaderTimeout = s3ResponseHeaderTimeout
			if tr.TLSClientConfig == nil {
				tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
			}
			tr.TLSClientConfig.MinVersion = tls.VersionTLS12
			if roots != nil {
				tr.TLSClientConfig.RootCAs = roots
			}
		})
	keyID, secret := cfg.AccessKeyID, cfg.SecretAccessKey
	opts := s3.Options{
		Region:       cfg.Region,
		UsePathStyle: cfg.PathStyle,
		HTTPClient:   httpClient,
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: keyID, SecretAccessKey: secret.Reveal(), Source: "pentmax configuration"}, nil
		}),
		// Default CRC trailers are not understood by every S3-compatible
		// server; integrity comes from the authenticated encryption anyway.
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
		ResponseChecksumValidation: aws.ResponseChecksumValidationWhenRequired,
	}
	if cfg.Endpoint != "" {
		opts.BaseEndpoint = aws.String(strings.TrimSuffix(cfg.Endpoint, "/"))
	}
	return &S3{client: s3.New(opts), bucket: cfg.Bucket, prefix: cfg.Prefix}, nil
}

// Name implements Backend.
func (*S3) Name() string { return "s3" }

func (b *S3) object(key string) *string { return aws.String(b.prefix + key) }

// Put implements Backend with a single PutObject of known length: S3
// stores an object only once it is complete. The payload is streamed
// without a signed hash (it cannot be hashed before it is sent); the
// blob's authenticated encryption protects its integrity.
func (b *S3) Put(ctx context.Context, key string, r io.Reader, size int64) error {
	if !ValidKey(key) {
		return errInvalidKey
	}
	body := &exactReader{r: r, left: size}
	_, err := b.client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:        aws.String(b.bucket),
		Key:           b.object(key),
		Body:          body,
		ContentLength: aws.Int64(size),
		ContentType:   aws.String("application/octet-stream"),
	}, s3.WithAPIOptions(v4.SwapComputePayloadSHA256ForUnsignedPayloadMiddleware))
	if err == nil {
		// The HTTP client may stop reading at Content-Length; surplus data
		// means the stored object is not the intended blob.
		if _, perr := body.Read(make([]byte, 1)); !errors.Is(perr, io.EOF) {
			err = errSizeMismatch
			if perr != nil {
				err = perr
			}
		}
	}
	if err != nil {
		// The server may have stored the object although the client saw an
		// error (e.g. surplus data detected after the last byte was sent).
		// Keys are never reused, so removing it cannot hit another blob.
		_ = b.Delete(context.WithoutCancel(ctx), key)
		return fmt.Errorf("storage: storing blob: %w", err)
	}
	return nil
}

// Get implements Backend.
func (b *S3) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	if !ValidKey(key) {
		return nil, errInvalidKey
	}
	out, err := b.client.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(b.bucket), Key: b.object(key)})
	if err != nil {
		var nsk *types.NoSuchKey
		var api smithy.APIError
		if errors.As(err, &nsk) || (errors.As(err, &api) && api.ErrorCode() == "NotFound") {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("storage: opening blob: %w", err)
	}
	return out.Body, nil
}

// Delete implements Backend.
func (b *S3) Delete(ctx context.Context, key string) error {
	if !ValidKey(key) {
		return errInvalidKey
	}
	if _, err := b.client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(b.bucket), Key: b.object(key)}); err != nil {
		return fmt.Errorf("storage: deleting blob: %w", err)
	}
	return nil
}

// List implements Backend. Single PutObject requests leave no partial
// objects, so there is nothing else to clean up.
func (b *S3) List(ctx context.Context, _ time.Time, fn func(Object) error) error {
	p := s3.NewListObjectsV2Paginator(b.client, &s3.ListObjectsV2Input{
		Bucket: aws.String(b.bucket), Prefix: aws.String(b.prefix),
	})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("storage: listing: %w", err)
		}
		for _, o := range page.Contents {
			key := strings.TrimPrefix(aws.ToString(o.Key), b.prefix)
			if !ValidKey(key) {
				continue
			}
			if err := fn(Object{Key: key, ModTime: aws.ToTime(o.LastModified)}); err != nil {
				return err
			}
		}
	}
	return nil
}

// Check implements Backend: the bucket must exist and be accessible.
func (b *S3) Check(ctx context.Context) error {
	if _, err := b.client.HeadBucket(ctx, &s3.HeadBucketInput{Bucket: aws.String(b.bucket)}); err != nil {
		return fmt.Errorf("storage: bucket %s is not accessible: %w", b.bucket, err)
	}
	return nil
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
		return nil, fmt.Errorf("%s is larger than %d bytes", path, limit)
	}
	return b, nil
}

// Open returns the configured backend and a function that releases it.
func Open(cfg config.Storage) (Backend, func() error, error) {
	switch cfg.Backend {
	case config.StorageVolume:
		v, err := OpenVolume(cfg.Path)
		if err != nil {
			return nil, nil, err
		}
		return v, v.Close, nil
	case config.StorageS3:
		s, err := OpenS3(cfg.S3)
		if err != nil {
			return nil, nil, err
		}
		return s, func() error { return nil }, nil
	default:
		return nil, nil, fmt.Errorf("storage: unknown backend %q", cfg.Backend)
	}
}
