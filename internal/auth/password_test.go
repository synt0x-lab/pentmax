package auth

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/text/unicode/norm"
)

// fastParams keep unit tests quick; the defaults are covered separately.
var fastParams = argonParams{memoryKiB: 64, time: 1, threads: 1, keyLen: 32, saltLen: 16}

func TestHashAndVerify(t *testing.T) {
	t.Parallel()

	h := newHasher(fastParams)
	enc, err := h.Hash(t.Context(), "correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(enc, "$argon2id$v=19$m=64,t=1,p=1$") {
		t.Errorf("unexpected encoding %q", enc)
	}
	again, _ := h.Hash(t.Context(), "correct horse battery staple")
	if again == enc {
		t.Error("two hashes of the same password are equal; salt missing")
	}

	ok, rehash, err := h.Verify(t.Context(), "correct horse battery staple", enc)
	if err != nil || !ok || rehash {
		t.Errorf("Verify(correct) = %v, %v, %v; want true, false, nil", ok, rehash, err)
	}
	ok, _, err = h.Verify(t.Context(), "correct horse battery stapl3", enc)
	if err != nil || ok {
		t.Errorf("Verify(wrong) = %v, %v; want false, nil", ok, err)
	}
}

func TestDefaultParams(t *testing.T) {
	t.Parallel()

	h := NewHasher()
	start := time.Now()
	enc, err := h.Hash(t.Context(), "a reasonably long passphrase")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("default Argon2id hash took %s", time.Since(start))
	if !strings.HasPrefix(enc, "$argon2id$v=19$m=65536,t=3,p=2$") {
		t.Errorf("default encoding %q", enc)
	}
	if ok, rehash, err := h.Verify(t.Context(), "a reasonably long passphrase", enc); !ok || rehash || err != nil {
		t.Errorf("Verify = %v, %v, %v", ok, rehash, err)
	}
}

func TestVerifyNormalizesUnicode(t *testing.T) {
	t.Parallel()

	h := newHasher(fastParams)
	composed := "jelszó-árvíztűrő" // precomposed characters
	decomposed := norm.NFD.String(composed)
	if composed == decomposed {
		t.Fatal("test strings must differ in their byte representation")
	}
	enc, err := h.Hash(t.Context(), composed)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _, _ := h.Verify(t.Context(), decomposed, enc); !ok {
		t.Error("decomposed form of the same password rejected")
	}
}

func TestVerifyReportsRehash(t *testing.T) {
	t.Parallel()

	old := newHasher(argonParams{memoryKiB: 32, time: 1, threads: 1, keyLen: 32, saltLen: 16})
	enc, err := old.Hash(t.Context(), "upgrade me please")
	if err != nil {
		t.Fatal(err)
	}
	ok, rehash, err := newHasher(fastParams).Verify(t.Context(), "upgrade me please", enc)
	if err != nil || !ok || !rehash {
		t.Errorf("Verify = %v, %v, %v; want true, true, nil", ok, rehash, err)
	}
}

func TestVerifyRejectsMalformedHashes(t *testing.T) {
	t.Parallel()

	h := newHasher(fastParams)
	valid, err := h.Hash(t.Context(), "some password here")
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(valid, "$")
	with := func(i int, v string) string {
		p := slices.Clone(parts)
		p[i] = v
		return strings.Join(p, "$")
	}

	for name, enc := range map[string]string{
		"empty":             "",
		"bcrypt":            "$2a$10$abcdefghijklmnopqrstuuxyzABCDEFGHIJKLMNOPQRSTUVWXYZ012",
		"argon2i":           with(1, "argon2i"),
		"wrong version":     with(2, "v=16"),
		"reordered params":  with(3, "t=1,m=64,p=1"),
		"extra param":       with(3, "m=64,t=1,p=1,x=2"),
		"huge memory (DoS)": with(3, "m=4194304,t=1,p=1"),
		"huge time (DoS)":   with(3, "m=64,t=1000,p=1"),
		"zero threads":      with(3, "m=64,t=1,p=0"),
		"short salt":        with(4, "c2FsdA"),
		"padded salt":       with(4, parts[4]+"=="),
		"short key":         with(5, "a2V5"),
		"extra field":       valid + "$x",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, _, err := h.Verify(t.Context(), "some password here", enc); !errors.Is(err, ErrMalformedHash) {
				t.Errorf("Verify error = %v, want ErrMalformedHash", err)
			}
		})
	}
}

func TestHashHonorsContextWhileQueued(t *testing.T) {
	t.Parallel()

	h := newHasher(fastParams)
	for range maxConcurrentHashes {
		h.sem <- struct{}{} // occupy every slot
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := h.Hash(ctx, "queued password"); !errors.Is(err, context.Canceled) {
		t.Errorf("Hash error = %v, want context.Canceled", err)
	}
}

func TestVerifyDummy(t *testing.T) {
	t.Parallel()

	h := newHasher(fastParams)
	h.VerifyDummy(t.Context(), "anything")
	if h.dummyHash == "" {
		t.Error("dummy hash not initialized")
	}
}
