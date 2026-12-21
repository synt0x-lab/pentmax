// Package auth verifies credentials: Argon2id password hashing, the password
// policy and the sign-in flow with throttling. Sessions are
// managed by the session package.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/crypto/argon2"
	"golang.org/x/text/unicode/norm"
)

// argonParams are Argon2id cost parameters.
type argonParams struct {
	memoryKiB uint32
	time      uint32
	threads   uint8
	keyLen    uint32
	saltLen   uint32
}

// defaultParams follow RFC 9106 §4 ("second recommended option": 64 MiB,
// t=3) with two lanes. With maxConcurrentHashes the peak memory for hashing
// is bounded to 128 MiB.
var defaultParams = argonParams{memoryKiB: 64 * 1024, time: 3, threads: 2, keyLen: 32, saltLen: 16}

// Bounds for parameters read from stored hashes. A tampered row must not be
// able to make verification arbitrarily expensive.
const (
	maxMemoryKiB = 256 * 1024
	maxTime      = 10
	maxThreads   = 8
	minKeyLen    = 16
	maxKeyLen    = 64
	minSaltLen   = 16
	maxSaltLen   = 64

	// maxConcurrentHashes bounds simultaneous Argon2id computations.
	maxConcurrentHashes = 2
)

// PeakHashBytes is the memory password hashing can take at once with the
// default parameters: maxConcurrentHashes computations of 64 MiB each.
const PeakHashBytes = maxConcurrentHashes * 64 << 20

// ErrMalformedHash is returned for stored hashes that cannot be parsed or
// use unsupported parameters.
var ErrMalformedHash = errors.New("malformed password hash")

var b64 = base64.RawStdEncoding

// Hasher hashes and verifies passwords with Argon2id. It is safe for
// concurrent use.
type Hasher struct {
	params argonParams
	sem    chan struct{}

	dummyOnce sync.Once
	dummyHash string
}

// NewHasher returns a hasher with the default parameters.
func NewHasher() *Hasher {
	return newHasher(defaultParams)
}

func newHasher(p argonParams) *Hasher {
	return &Hasher{params: p, sem: make(chan struct{}, maxConcurrentHashes)}
}

// Hash returns the PHC-format Argon2id hash of password (normalized with
// NFKC first).
func (h *Hasher) Hash(ctx context.Context, password string) (string, error) {
	salt := make([]byte, h.params.saltLen)
	_, _ = rand.Read(salt) // never fails on supported platforms
	key, err := h.derive(ctx, password, salt, h.params)
	if err != nil {
		return "", err
	}
	return encodeHash(h.params, salt, key), nil
}

// Verify reports whether password matches encoded and whether the hash
// should be replaced because it uses outdated parameters.
func (h *Hasher) Verify(ctx context.Context, password, encoded string) (ok, needsRehash bool, err error) {
	p, salt, want, err := decodeHash(encoded)
	if err != nil {
		return false, false, err
	}
	got, err := h.derive(ctx, password, salt, p)
	if err != nil {
		return false, false, err
	}
	if subtle.ConstantTimeCompare(got, want) != 1 {
		return false, false, nil
	}
	return true, p != h.params, nil
}

// VerifyDummy spends the same effort as Verify against a random hash. It is
// used when there is no account or no hash to check, so that response times
// do not reveal whether an account exists.
func (h *Hasher) VerifyDummy(ctx context.Context, password string) {
	h.dummyOnce.Do(func() {
		random := make([]byte, 32)
		_, _ = rand.Read(random)
		h.dummyHash, _ = h.Hash(context.Background(), b64.EncodeToString(random))
	})
	_, _, _ = h.Verify(ctx, password, h.dummyHash)
}

// derive runs Argon2id once a slot is free, or fails when ctx ends first.
func (h *Hasher) derive(ctx context.Context, password string, salt []byte, p argonParams) ([]byte, error) {
	select {
	case h.sem <- struct{}{}:
	case <-ctx.Done():
		return nil, fmt.Errorf("waiting to hash password: %w", ctx.Err())
	}
	defer func() { <-h.sem }()
	return argon2.IDKey([]byte(normalizePassword(password)), salt, p.time, p.memoryKiB, p.threads, p.keyLen), nil
}

// normalizePassword applies NFKC (NIST SP 800-63B §5.1.1.2), so that the
// same password typed on different systems produces the same hash.
func normalizePassword(s string) string {
	return norm.NFKC.String(s)
}

func encodeHash(p argonParams, salt, key []byte) string {
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, p.memoryKiB, p.time, p.threads, b64.EncodeToString(salt), b64.EncodeToString(key))
}

// decodeHash parses "$argon2id$v=19$m=…,t=…,p=…$salt$key" strictly.
func decodeHash(encoded string) (argonParams, []byte, []byte, error) {
	var p argonParams
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != "v="+strconv.Itoa(argon2.Version) {
		return p, nil, nil, ErrMalformedHash
	}

	var m, t, threads uint64
	fields := strings.Split(parts[3], ",")
	if len(fields) != 3 {
		return p, nil, nil, ErrMalformedHash
	}
	for i, f := range fields {
		name, val, ok := strings.Cut(f, "=")
		want := [...]string{"m", "t", "p"}[i]
		if !ok || name != want {
			return p, nil, nil, ErrMalformedHash
		}
		n, err := strconv.ParseUint(val, 10, 32)
		if err != nil {
			return p, nil, nil, ErrMalformedHash
		}
		switch i {
		case 0:
			m = n
		case 1:
			t = n
		case 2:
			threads = n
		}
	}
	if threads < 1 || threads > maxThreads || t < 1 || t > maxTime || m < 8*threads || m > maxMemoryKiB {
		return p, nil, nil, ErrMalformedHash
	}

	salt, err := b64.Strict().DecodeString(parts[4])
	if err != nil || len(salt) < minSaltLen || len(salt) > maxSaltLen {
		return p, nil, nil, ErrMalformedHash
	}
	key, err := b64.Strict().DecodeString(parts[5])
	if err != nil || len(key) < minKeyLen || len(key) > maxKeyLen {
		return p, nil, nil, ErrMalformedHash
	}

	p = argonParams{
		memoryKiB: uint32(m),         // bounded above
		time:      uint32(t),         // bounded above
		threads:   uint8(threads),    // bounded above
		keyLen:    uint32(len(key)),  //nolint:gosec // G115: at most maxKeyLen.
		saltLen:   uint32(len(salt)), //nolint:gosec // G115: at most maxSaltLen.
	}
	return p, salt, key, nil
}
