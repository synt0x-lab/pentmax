package storage

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"regexp"
	"testing"
)

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func encrypt(t *testing.T, dek, fileID, plain []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := NewEncryptWriter(&buf, dek, fileID)
	if err != nil {
		t.Fatal(err)
	}
	// Uneven write sizes exercise the segment buffering.
	for p := plain; len(p) > 0; {
		n := min(len(p), 7777)
		if _, err := w.Write(p[:n]); err != nil {
			t.Fatal(err)
		}
		p = p[n:]
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func decrypt(dek, fileID, blob []byte) ([]byte, error) {
	r, err := NewDecryptReader(bytes.NewReader(blob), dek, fileID)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

func TestEncryptRoundTrip(t *testing.T) {
	t.Parallel()

	dek, fileID := randomBytes(t, DEKSize), randomBytes(t, 16)
	for _, n := range []int{0, 1, SegmentSize - 1, SegmentSize, SegmentSize + 1, 3 * SegmentSize, 3*SegmentSize + 7} {
		plain := randomBytes(t, n)
		blob := encrypt(t, dek, fileID, plain)
		if int64(len(blob)) != CiphertextSize(int64(n)) {
			t.Errorf("n=%d: blob is %d bytes, CiphertextSize says %d", n, len(blob), CiphertextSize(int64(n)))
		}
		got, err := decrypt(dek, fileID, blob)
		if err != nil || !bytes.Equal(got, plain) {
			t.Errorf("n=%d: round trip failed: %v", n, err)
		}
		if n > 64 && bytes.Contains(blob, plain[:64]) {
			t.Errorf("n=%d: plaintext visible in blob", n)
		}
	}
}

// segments splits a blob into its header and segments.
func segments(blob []byte) (head []byte, segs [][]byte) {
	head, rest := blob[:headerSize], blob[headerSize:]
	for len(rest) > 0 {
		n := min(len(rest), SegmentSize+tagSize)
		segs = append(segs, rest[:n])
		rest = rest[n:]
	}
	return head, segs
}

func join(head []byte, segs ...[]byte) []byte {
	out := append([]byte(nil), head...)
	for _, s := range segs {
		out = append(out, s...)
	}
	return out
}

func TestDecryptFailsClosed(t *testing.T) {
	t.Parallel()

	dek, fileID := randomBytes(t, DEKSize), randomBytes(t, 16)
	plain := randomBytes(t, 3*SegmentSize+100)
	blob := encrypt(t, dek, fileID, plain)
	head, segs := segments(blob)
	if len(segs) != 4 {
		t.Fatalf("got %d segments, want 4", len(segs))
	}
	flip := func(b []byte, i int) []byte {
		c := append([]byte(nil), b...)
		c[i] ^= 0x01
		return c
	}

	tests := []struct {
		name   string
		dek    []byte
		fileID []byte
		blob   []byte
	}{
		{"wrong key", randomBytes(t, DEKSize), fileID, blob},
		{"other file (swapped blob)", dek, randomBytes(t, 16), blob},
		{"bit flip in first segment", dek, fileID, flip(blob, headerSize+10)},
		{"bit flip in last tag", dek, fileID, flip(blob, len(blob)-1)},
		{"truncated at segment boundary", dek, fileID, join(head, segs[0], segs[1], segs[2])},
		{"truncated inside a segment", dek, fileID, blob[:len(blob)-50]},
		{"only the header", dek, fileID, head},
		{"empty blob", dek, fileID, nil},
		{"segment appended", dek, fileID, join(head, segs[0], segs[1], segs[2], segs[3], segs[3])},
		{"bytes appended", dek, fileID, append(append([]byte(nil), blob...), 0)},
		{"segments swapped", dek, fileID, join(head, segs[1], segs[0], segs[2], segs[3])},
		{"segment dropped", dek, fileID, join(head, segs[0], segs[2], segs[3])},
		{"unknown version", dek, fileID, flip(blob, headerSize-1)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := decrypt(tt.dek, tt.fileID, tt.blob)
			if !errors.Is(err, ErrDecrypt) {
				t.Fatalf("err = %v, want ErrDecrypt", err)
			}
			// Nothing beyond the authenticated prefix may be released.
			if !bytes.HasPrefix(plain, got) {
				t.Error("released plaintext that is not a prefix of the original")
			}
		})
	}
}

func TestDecryptReleasesNoUnauthenticatedSegment(t *testing.T) {
	t.Parallel()

	dek, fileID := randomBytes(t, DEKSize), randomBytes(t, 16)
	plain := randomBytes(t, 2*SegmentSize+10)
	blob := encrypt(t, dek, fileID, plain)
	blob[headerSize+SegmentSize+tagSize+5] ^= 0x80 // second segment
	got, err := decrypt(dek, fileID, blob)
	if !errors.Is(err, ErrDecrypt) {
		t.Fatalf("err = %v, want ErrDecrypt", err)
	}
	if len(got) != SegmentSize {
		t.Errorf("released %d bytes, want exactly the first segment (%d)", len(got), SegmentSize)
	}
}

func TestKeyring(t *testing.T) {
	t.Parallel()

	oldKey, newKey := randomBytes(t, 32), randomBytes(t, 32)
	oldRing, err := NewKeyring(oldKey)
	if err != nil {
		t.Fatal(err)
	}
	fileID := randomBytes(t, 16)
	dek, wrapped, kid, err := oldRing.NewDEK(fileID)
	if err != nil || len(dek) != DEKSize || len(wrapped) != WrappedDEKSize || kid != KeyID(oldKey) {
		t.Fatalf("NewDEK = %d, %d, %q, %v", len(dek), len(wrapped), kid, err)
	}
	if bytes.Contains(wrapped, dek) {
		t.Fatal("wrapped key contains the plain key")
	}

	// After a rotation the old key still unwraps; new keys use the new one.
	ring, err := NewKeyring(oldKey, newKey)
	if err != nil {
		t.Fatal(err)
	}
	if ring.CurrentKeyID() != KeyID(newKey) || !ring.Has(kid) {
		t.Fatalf("current = %s, has old = %v", ring.CurrentKeyID(), ring.Has(kid))
	}
	got, err := ring.Unwrap(kid, wrapped, fileID)
	if err != nil || !bytes.Equal(got, dek) {
		t.Fatalf("Unwrap with rotated ring: %v", err)
	}
	rewrapped, err := ring.Wrap(dek, fileID)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ring.Unwrap(ring.CurrentKeyID(), rewrapped, fileID); err != nil || !bytes.Equal(got, dek) {
		t.Fatalf("Unwrap after rewrap: %v", err)
	}

	newOnly, err := NewKeyring(newKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newOnly.Unwrap(kid, wrapped, fileID); !errors.Is(err, ErrUnknownKey) {
		t.Errorf("removed key: err = %v, want ErrUnknownKey", err)
	}
	// A wrong key under the right ID (e.g. a replaced key file line).
	if _, err := newOnly.Unwrap(newOnly.CurrentKeyID(), wrapped, fileID); !errors.Is(err, ErrDecrypt) {
		t.Errorf("wrong key: err = %v, want ErrDecrypt", err)
	}
	if _, err := ring.Unwrap(kid, wrapped, randomBytes(t, 16)); !errors.Is(err, ErrDecrypt) {
		t.Errorf("other file: err = %v, want ErrDecrypt", err)
	}
	tampered := append([]byte(nil), wrapped...)
	tampered[20] ^= 1
	if _, err := ring.Unwrap(kid, tampered, fileID); !errors.Is(err, ErrDecrypt) {
		t.Errorf("tampered: err = %v, want ErrDecrypt", err)
	}
	if _, err := ring.Unwrap(kid, wrapped[:10], fileID); !errors.Is(err, ErrDecrypt) {
		t.Errorf("short: err = %v, want ErrDecrypt", err)
	}

	if _, err := NewKeyring(oldKey, oldKey); err == nil {
		t.Error("duplicate keys accepted")
	}
	if _, err := NewKeyring(randomBytes(t, 16)); err == nil {
		t.Error("128-bit key accepted")
	}
	if _, err := NewKeyring(); err == nil {
		t.Error("empty key ring accepted")
	}
	if !regexp.MustCompile(`^[0-9a-f]{16}$`).MatchString(KeyID(oldKey)) {
		t.Errorf("KeyID = %q", KeyID(oldKey))
	}
}
