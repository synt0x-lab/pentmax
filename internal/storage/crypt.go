// Package storage keeps files encrypted at rest.
//
// Every file gets its own random 256-bit data key (DEK). The DEK encrypts
// the file with AES-256-GCM in 64 KiB segments (a STREAM construction, see
// EncryptWriter) and is itself encrypted ("wrapped") with the current
// key-encryption key (KEK) of the Keyring. The wrapped DEK and the KEK's ID
// are stored in the database, not with the blob, so that rotating the KEK
// rewraps small database values instead of re-encrypting every blob.
//
// Every ciphertext is bound to the file's ID: the wrapped DEK and every
// segment authenticate it as associated data, so blobs and wrapped keys
// cannot be swapped between files without detection.
//
// Backends (volume directory, S3 bucket) only ever see ciphertext under
// server-generated names (ValidKey).
package storage

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"

	"github.com/synt0x-lab/pentmax/internal/config"
)

const (
	// SegmentSize is the plaintext size of every segment but the last.
	SegmentSize = 64 << 10
	// DEKSize is the length of a data key (AES-256).
	DEKSize = 32
	// formatMagic and formatVersion start every blob. A new layout needs a
	// new version and decryption support for both.
	formatMagic   = "PMX"
	formatVersion = 1
	headerSize    = len(formatMagic) + 1
	tagSize       = 16
	nonceSize     = 12
	// maxSegments keeps the 32-bit segment counter from wrapping.
	maxSegments = 1<<32 - 1
	// keyIDDomain and wrapDomain separate the uses of the KEKs.
	keyIDDomain = "pentmax-storage-key-id-v1\x00"
	wrapDomain  = "pentmax-storage-dek-v1\x00"
	// WrappedDEKSize is the length of a wrapped DEK: nonce, DEK, tag.
	WrappedDEKSize = nonceSize + DEKSize + tagSize
)

var (
	// ErrUnknownKey means the KEK that wrapped a DEK is not in the key ring.
	ErrUnknownKey = errors.New("storage: the key that encrypted this file is not configured")
	// ErrDecrypt means a wrapped key or a blob failed authentication: wrong
	// key, corruption, tampering, truncation or a swapped blob.
	ErrDecrypt = errors.New("storage: decryption failed")
)

// Keyring holds the key-encryption keys. The last configured key wraps new
// DEKs; all keys unwrap.
type Keyring struct {
	keys    map[string]cipher.AEAD
	current string
}

// NewKeyring builds a key ring from 32-byte keys, oldest first.
func NewKeyring(keys ...[]byte) (*Keyring, error) {
	if len(keys) == 0 {
		return nil, errors.New("storage: no key-encryption key")
	}
	k := &Keyring{keys: make(map[string]cipher.AEAD, len(keys))}
	for _, key := range keys {
		aead, err := newGCM(key)
		if err != nil {
			return nil, err
		}
		kid := KeyID(key)
		if _, dup := k.keys[kid]; dup {
			return nil, errors.New("storage: duplicate key-encryption key")
		}
		k.keys[kid] = aead
		k.current = kid
	}
	return k, nil
}

// KeyringFromConfig builds the key ring from storage.keys
// (config.StorageKeys validates it).
func KeyringFromConfig(s config.Secret) (*Keyring, error) {
	keys, err := config.StorageKeys(s)
	if err != nil {
		return nil, err
	}
	return NewKeyring(keys...)
}

// KeyID is the public fingerprint of a KEK stored with every DEK it wraps:
// the first 16 hex digits of a domain-separated SHA-256. Revealing it does
// not weaken a 256-bit key.
func KeyID(key []byte) string {
	sum := sha256.Sum256(append([]byte(keyIDDomain), key...))
	return hex.EncodeToString(sum[:])[:16]
}

// CurrentKeyID identifies the KEK that wraps new DEKs.
func (k *Keyring) CurrentKeyID() string { return k.current }

// Has reports whether the key ring can unwrap DEKs wrapped by kid.
func (k *Keyring) Has(kid string) bool {
	_, ok := k.keys[kid]
	return ok
}

// NewDEK returns a fresh random data key for the file fileID, wrapped with
// the current KEK.
func (k *Keyring) NewDEK(fileID []byte) (dek, wrapped []byte, kid string, err error) {
	dek = make([]byte, DEKSize)
	_, _ = rand.Read(dek) // crypto/rand.Read never returns an error (Go ≥ 1.24)
	wrapped, err = k.Wrap(dek, fileID)
	return dek, wrapped, k.current, err
}

// Wrap encrypts dek for fileID with the current KEK.
func (k *Keyring) Wrap(dek, fileID []byte) ([]byte, error) {
	if len(dek) != DEKSize {
		return nil, errors.New("storage: invalid data key length")
	}
	nonce := make([]byte, nonceSize, WrappedDEKSize)
	_, _ = rand.Read(nonce)
	return k.keys[k.current].Seal(nonce, nonce, dek, wrapAAD(fileID)), nil
}

// Unwrap decrypts a DEK wrapped by kid for fileID. It fails closed with
// ErrUnknownKey or ErrDecrypt.
func (k *Keyring) Unwrap(kid string, wrapped, fileID []byte) ([]byte, error) {
	aead, ok := k.keys[kid]
	if !ok {
		return nil, ErrUnknownKey
	}
	if len(wrapped) != WrappedDEKSize {
		return nil, ErrDecrypt
	}
	dek, err := aead.Open(nil, wrapped[:nonceSize], wrapped[nonceSize:], wrapAAD(fileID))
	if err != nil {
		return nil, ErrDecrypt
	}
	return dek, nil
}

func wrapAAD(fileID []byte) []byte {
	return append([]byte(wrapDomain), fileID...)
}

func newGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != DEKSize {
		return nil, errors.New("storage: keys must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// CiphertextSize is the blob size of a plaintext of n bytes: the header,
// the plaintext and one tag per segment. A plaintext that fills its last
// segment exactly has no empty trailing segment; an empty plaintext has one
// empty segment.
func CiphertextSize(n int64) int64 {
	segments := max(1, (n+SegmentSize-1)/SegmentSize)
	return int64(headerSize) + n + segments*tagSize
}

func header() []byte {
	return append([]byte(formatMagic), formatVersion)
}

// segmentNonce is the nonce of segment i: 7 zero bytes, the 32-bit
// big-endian counter and a final-segment flag. Every DEK encrypts exactly
// one blob, so counter and flag make every nonce unique; the counter stops
// reordering, the flag stops truncation and appending.
func segmentNonce(dst []byte, i uint64, last bool) []byte {
	clear(dst)
	binary.BigEndian.PutUint32(dst[7:11], uint32(i)) //nolint:gosec // G115: i ≤ maxSegments, checked by the callers.
	if last {
		dst[11] = 1
	}
	return dst
}

// segmentAAD binds every segment to the format version and the file.
func segmentAAD(fileID []byte) []byte {
	return append(header(), fileID...)
}

// EncryptWriter encrypts a stream for one file. Plaintext is buffered into
// segments; a full segment is sealed only once more data follows, so that
// Close can mark the final segment. Close must be called to write it.
type EncryptWriter struct {
	w      io.Writer
	aead   cipher.AEAD
	aad    []byte
	buf    []byte
	out    []byte
	nonce  []byte
	seq    uint64
	closed bool
	err    error
}

// NewEncryptWriter writes the blob header to w and returns a writer that
// encrypts with dek for fileID.
func NewEncryptWriter(w io.Writer, dek, fileID []byte) (*EncryptWriter, error) {
	aead, err := newGCM(dek)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(header()); err != nil {
		return nil, err
	}
	return &EncryptWriter{
		w: w, aead: aead, aad: segmentAAD(fileID),
		buf: make([]byte, 0, SegmentSize), out: make([]byte, 0, SegmentSize+tagSize), nonce: make([]byte, nonceSize),
	}, nil
}

// Write encrypts p.
func (e *EncryptWriter) Write(p []byte) (int, error) {
	if e.err != nil {
		return 0, e.err
	}
	if e.closed {
		return 0, errors.New("storage: write after close")
	}
	n := 0
	for len(p) > 0 {
		if len(e.buf) == SegmentSize {
			// More data follows a full segment: it is not the last one.
			if err := e.seal(false); err != nil {
				return n, err
			}
		}
		c := copy(e.buf[len(e.buf):SegmentSize], p)
		e.buf = e.buf[:len(e.buf)+c]
		p = p[c:]
		n += c
	}
	return n, nil
}

// Close seals the final segment. It does not close the underlying writer.
func (e *EncryptWriter) Close() error {
	if e.err != nil {
		return e.err
	}
	if e.closed {
		return nil
	}
	e.closed = true
	return e.seal(true)
}

func (e *EncryptWriter) seal(last bool) error {
	if e.seq >= maxSegments {
		e.err = errors.New("storage: file too large")
		return e.err
	}
	e.out = e.aead.Seal(e.out[:0], segmentNonce(e.nonce, e.seq, last), e.buf, e.aad)
	e.seq++
	e.buf = e.buf[:0]
	if _, err := e.w.Write(e.out); err != nil {
		e.err = err
		return err
	}
	return nil
}

// DecryptReader decrypts a blob written by EncryptWriter. Every segment is
// authenticated before any of its plaintext is returned; a missing, extra,
// reordered or modified segment yields ErrDecrypt. The plaintext ends (EOF)
// only after the final segment authenticated.
type DecryptReader struct {
	r     *bufio.Reader
	aead  cipher.AEAD
	aad   []byte
	in    []byte
	plain []byte
	pos   int
	nonce []byte
	seq   uint64
	done  bool
	err   error
}

// NewDecryptReader checks the blob header and returns a reader that
// decrypts with dek for fileID.
func NewDecryptReader(r io.Reader, dek, fileID []byte) (*DecryptReader, error) {
	aead, err := newGCM(dek)
	if err != nil {
		return nil, err
	}
	br := bufio.NewReaderSize(r, SegmentSize+tagSize+1)
	h := make([]byte, headerSize)
	if _, err := io.ReadFull(br, h); err != nil {
		return nil, fmt.Errorf("%w: reading header: %w", ErrDecrypt, err)
	}
	if string(h) != string(header()) {
		return nil, fmt.Errorf("%w: unknown blob format", ErrDecrypt)
	}
	return &DecryptReader{
		r: br, aead: aead, aad: segmentAAD(fileID),
		in: make([]byte, SegmentSize+tagSize), nonce: make([]byte, nonceSize),
	}, nil
}

// Read returns decrypted plaintext.
func (d *DecryptReader) Read(p []byte) (int, error) {
	for d.pos == len(d.plain) {
		if d.err != nil {
			return 0, d.err
		}
		if d.done {
			return 0, io.EOF
		}
		d.err = d.next()
	}
	n := copy(p, d.plain[d.pos:])
	d.pos += n
	return n, nil
}

// next decrypts the following segment. A segment is the last one when the
// stream ends right after it.
func (d *DecryptReader) next() error {
	n, err := io.ReadFull(d.r, d.in)
	last := false
	switch {
	case errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF):
		last = true
	case err != nil:
		return err
	default:
		if _, perr := d.r.Peek(1); errors.Is(perr, io.EOF) {
			last = true
		} else if perr != nil {
			return perr
		}
	}
	if n < tagSize || d.seq >= maxSegments {
		return ErrDecrypt
	}
	plain, oerr := d.aead.Open(d.in[:0], segmentNonce(d.nonce, d.seq, last), d.in[:n], d.aad)
	if oerr != nil {
		return ErrDecrypt
	}
	d.seq++
	d.plain, d.pos = plain, 0
	d.done = last
	return nil
}
