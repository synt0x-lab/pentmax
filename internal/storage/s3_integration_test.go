//go:build integration

package storage_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/storage"
	"github.com/synt0x-lab/pentmax/internal/storage/storagetest"
)

var s3Server *storagetest.Server

func TestMain(m *testing.M) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	srv, err := storagetest.Start(ctx)
	cancel()
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "storagetest: starting S3 gateway: %v\n", err)
		os.Exit(1)
	}
	s3Server = srv
	code := m.Run()
	stopCtx, stopCancel := context.WithTimeout(context.Background(), time.Minute)
	_ = srv.Terminate(stopCtx)
	stopCancel()
	os.Exit(code)
}

func openS3(t *testing.T) *storage.S3 {
	t.Helper()
	b, err := storage.OpenS3(s3Server.Config())
	if err != nil {
		t.Fatal(err)
	}
	return b
}

const key1 = "0190f1a2b3c4d5e6f708192a3b4c5d6e" // A blob name, not a secret. gitleaks:allow

func TestS3RoundTrip(t *testing.T) {
	t.Parallel()

	b := openS3(t)
	ctx := t.Context()
	if err := b.Check(ctx); err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 3*storage.SegmentSize+11)
	_, _ = rand.Read(data)
	if err := b.Put(ctx, key1, bytes.NewReader(data), int64(len(data))); err != nil {
		t.Fatal(err)
	}
	rc, err := b.Get(ctx, key1)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("Get returned %d bytes, %v", len(got), err)
	}

	var listed []string
	if err := b.List(ctx, time.Now(), func(o storage.Object) error {
		listed = append(listed, o.Key)
		if time.Since(o.ModTime) > time.Hour {
			t.Errorf("implausible modification time %s", o.ModTime)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(listed) != 1 || listed[0] != key1 {
		t.Errorf("List = %v", listed)
	}

	if err := b.Delete(ctx, key1); err != nil {
		t.Fatal(err)
	}
	if err := b.Delete(ctx, key1); err != nil {
		t.Errorf("deleting a missing object: %v", err)
	}
	if _, err := b.Get(ctx, key1); !errors.Is(err, storage.ErrNotFound) {
		t.Errorf("Get after Delete: %v", err)
	}
}

func TestS3PutLeavesNothingOnFailure(t *testing.T) {
	t.Parallel()

	b := openS3(t)
	ctx := t.Context()
	for _, tt := range []struct {
		name string
		body string
	}{{"short body", "abc"}, {"long body", "abcde"}} {
		if err := b.Put(ctx, key1, strings.NewReader(tt.body), 4); err == nil {
			t.Errorf("%s accepted", tt.name)
		}
		if _, err := b.Get(ctx, key1); !errors.Is(err, storage.ErrNotFound) {
			t.Errorf("%s: partial object left behind: %v", tt.name, err)
		}
	}
	for _, key := range []string{"../" + key1[3:], strings.ToUpper(key1), ""} {
		if err := b.Put(ctx, key, strings.NewReader("x"), 1); err == nil {
			t.Errorf("invalid key %q accepted", key)
		}
	}
}

// TestS3EncryptedPipeline streams a file through encryption into the
// bucket and back, as the attachment service does.
func TestS3EncryptedPipeline(t *testing.T) {
	t.Parallel()

	b := openS3(t)
	ctx := t.Context()
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	ring, err := storage.NewKeyring(k)
	if err != nil {
		t.Fatal(err)
	}
	fileID := []byte("0123456789abcdef")
	dek, wrapped, kid, err := ring.NewDEK(fileID)
	if err != nil {
		t.Fatal(err)
	}
	plain := make([]byte, 2*storage.SegmentSize)
	_, _ = rand.Read(plain)

	pr, pw := io.Pipe()
	go func() {
		w, err := storage.NewEncryptWriter(pw, dek, fileID)
		if err == nil {
			_, err = w.Write(plain)
		}
		if err == nil {
			err = w.Close()
		}
		_ = pw.CloseWithError(err)
	}()
	if err := b.Put(ctx, key1, pr, storage.CiphertextSize(int64(len(plain)))); err != nil {
		t.Fatal(err)
	}

	rc, err := b.Get(ctx, key1)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rc.Close() }()
	dek2, err := ring.Unwrap(kid, wrapped, fileID)
	if err != nil {
		t.Fatal(err)
	}
	r, err := storage.NewDecryptReader(rc, dek2, fileID)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(r)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("decrypted %d bytes, %v", len(got), err)
	}
}

func TestS3CheckFailsForMissingBucket(t *testing.T) {
	t.Parallel()

	cfg := s3Server.Config()
	cfg.Bucket = "no-such-bucket"
	b, err := storage.OpenS3(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Check(t.Context()); err == nil {
		t.Error("Check succeeded for a missing bucket")
	}

	cfg = s3Server.Config()
	cfg.SecretAccessKey = storagetest.WrongSecret()
	b, err = storage.OpenS3(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Check(t.Context()); err == nil {
		t.Error("Check succeeded with wrong credentials")
	}
}
