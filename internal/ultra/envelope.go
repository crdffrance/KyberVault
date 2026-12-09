// Package ultra implements the versioned Ascon-128a outer envelope used by
// Ultra Parano vaults. Ascon-128a here is the v1.2 CIRCL profile; it is not
// the byte-incompatible Ascon-AEAD128 profile in NIST SP 800-232.
package ultra

import (
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/cloudflare/circl/cipher/ascon"
	"github.com/crdffrance/KyberVault/internal/memoryguard"
	"golang.org/x/crypto/argon2"
)

const (
	chunkSize  = 64 * 1024
	headerSize = 8 + 16 + 8 // Magic, Argon2id salt, nonce prefix.
	keySize    = ascon.KeySize
)

var magic = [8]byte{'K', 'V', 'U', 'L', 'T', 'R', 'A', '1'}

var ErrFormat = errors.New("unsupported Ultra Parano envelope")

// IsHeader recognizes the fixed version prefix without consuming input.
func IsHeader(prefix []byte) bool {
	return len(prefix) >= len(magic) && bytes.Equal(prefix[:len(magic)], magic[:])
}

// ValidateHeader checks the bounded, fixed-size public header.
func ValidateHeader(r io.Reader) error {
	var header [headerSize]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return fmt.Errorf("read Ultra Parano header: %w", err)
	}
	if !IsHeader(header[:]) {
		return ErrFormat
	}
	return nil
}

func deriveKey(phrase string, salt []byte) []byte {
	password, release := memoryguard.Buffer(len(phrase))
	defer release()
	copy(password, phrase)
	return argon2.IDKey(password, salt, 3, 64*1024, 4, keySize)
}

func newAEAD(phrase string, salt []byte) (cipher.AEAD, error) {
	derived := deriveKey(phrase, salt)
	key, release := memoryguard.Buffer(len(derived))
	defer release()
	copy(key, derived)
	clear(derived)
	return ascon.New(key, ascon.Ascon128a)
}

// Writer authenticates each 64 KiB frame and a final empty frame. Close must
// succeed before the output is published. It never closes the underlying writer.
type Writer struct {
	out           io.Writer
	aead          cipher.AEAD
	header        [headerSize]byte
	buffer        []byte
	releaseBuffer func()
	used          int
	counter       uint64
	err           error
	closed        bool
}

func NewWriter(out io.Writer, phrase string) (*Writer, error) {
	if phrase == "" {
		return nil, errors.New("Ultra Parano passphrase is empty")
	}
	w := &Writer{out: out}
	w.buffer, w.releaseBuffer = memoryguard.Buffer(chunkSize)
	copy(w.header[:], magic[:])
	if _, err := rand.Read(w.header[len(magic):]); err != nil {
		w.Abort()
		return nil, err
	}
	var err error
	w.aead, err = newAEAD(phrase, w.header[8:24])
	if err != nil {
		w.Abort()
		return nil, err
	}
	if err := writeFull(out, w.header[:]); err != nil {
		w.Abort()
		return nil, err
	}
	return w, nil
}

func (w *Writer) Write(p []byte) (int, error) {
	if w.closed {
		return 0, errors.New("Ultra Parano writer is closed")
	}
	if w.err != nil {
		return 0, w.err
	}
	written := 0
	for len(p) > 0 {
		n := copy(w.buffer[w.used:], p)
		w.used += n
		written += n
		p = p[n:]
		if w.used == chunkSize {
			if err := w.frame(w.buffer[:w.used]); err != nil {
				w.err = err
				w.Abort()
				return written, err
			}
			clear(w.buffer[:w.used])
			w.used = 0
		}
	}
	return written, nil
}

func (w *Writer) Close() error {
	if w.closed {
		return w.err
	}
	w.closed = true
	defer w.release()
	if w.err != nil {
		return w.err
	}
	if w.used > 0 {
		w.err = w.frame(w.buffer[:w.used])
		if w.err != nil {
			return w.err
		}
		w.used = 0
	}
	w.err = w.frame(nil)
	return w.err
}

// Abort wipes the buffered plaintext without writing a final frame. It is
// safe to call after either success or failure.
func (w *Writer) Abort() {
	w.closed = true
	w.release()
}

func (w *Writer) release() {
	if w.releaseBuffer != nil {
		w.releaseBuffer()
		w.releaseBuffer = nil
	}
	w.used = 0
	w.aead = nil
}

func (w *Writer) frame(plain []byte) error {
	if w.counter == ^uint64(0) {
		return errors.New("Ultra Parano frame counter exhausted")
	}
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(plain)))
	var aad [headerSize + 4]byte
	copy(aad[:], w.header[:])
	copy(aad[headerSize:], length[:])
	nonce := frameNonce(w.header[24:], w.counter)
	w.counter++
	sealed := w.aead.Seal(nil, nonce[:], plain, aad[:])
	if err := writeFull(w.out, length[:]); err != nil {
		return err
	}
	return writeFull(w.out, sealed)
}

func writeFull(w io.Writer, p []byte) error {
	for len(p) != 0 {
		n, err := w.Write(p)
		if err != nil {
			return err
		}
		if n <= 0 || n > len(p) {
			return io.ErrShortWrite
		}
		p = p[n:]
	}
	return nil
}

func frameNonce(prefix []byte, counter uint64) [ascon.NonceSize]byte {
	var nonce [ascon.NonceSize]byte
	copy(nonce[:8], prefix)
	binary.BigEndian.PutUint64(nonce[8:], counter)
	return nonce
}

// Reader releases only individually authenticated frames. It rejects a
// missing final frame and trailing ciphertext before reporting EOF.
type Reader struct {
	in            io.Reader
	aead          cipher.AEAD
	header        [headerSize]byte
	pending       []byte
	buffer        []byte
	releaseBuffer func()
	counter       uint64
	done          bool
	closed        bool
	err           error
}

func NewReader(in io.Reader, phrase string) (*Reader, error) {
	if phrase == "" {
		return nil, errors.New("Ultra Parano passphrase is empty")
	}
	r := &Reader{in: in}
	if _, err := io.ReadFull(in, r.header[:]); err != nil {
		return nil, fmt.Errorf("read Ultra Parano header: %w", err)
	}
	if !IsHeader(r.header[:]) {
		return nil, ErrFormat
	}
	var err error
	r.aead, err = newAEAD(phrase, r.header[8:24])
	if err != nil {
		return nil, err
	}
	r.buffer, r.releaseBuffer = memoryguard.Buffer(chunkSize)
	return r, nil
}

func (r *Reader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if r.err != nil {
		return 0, r.err
	}
	if r.done {
		return 0, io.EOF
	}
	if r.closed {
		return 0, errors.New("Ultra Parano reader is closed")
	}
	for len(r.pending) == 0 && !r.done {
		if err := r.next(); err != nil {
			r.err = err
			_ = r.Close()
			return 0, err
		}
	}
	if r.done {
		return 0, io.EOF
	}
	n := copy(p, r.pending)
	clear(r.pending[:n])
	r.pending = r.pending[n:]
	return n, nil
}

func (r *Reader) next() error {
	if r.counter == ^uint64(0) {
		return errors.New("Ultra Parano frame counter exhausted")
	}
	var length [4]byte
	if _, err := io.ReadFull(r.in, length[:]); err != nil {
		return fmt.Errorf("read Ultra Parano frame length: %w", err)
	}
	size := binary.BigEndian.Uint32(length[:])
	if size > chunkSize {
		return ErrFormat
	}
	sealed := make([]byte, int(size)+ascon.TagSize)
	if _, err := io.ReadFull(r.in, sealed); err != nil {
		return fmt.Errorf("read Ultra Parano frame: %w", err)
	}
	var aad [headerSize + 4]byte
	copy(aad[:], r.header[:])
	copy(aad[headerSize:], length[:])
	nonce := frameNonce(r.header[24:], r.counter)
	r.counter++
	plain, err := r.aead.Open(r.buffer[:0], nonce[:], sealed, aad[:])
	if err != nil {
		clear(r.buffer[:])
		return fmt.Errorf("authenticate Ultra Parano frame: %w", err)
	}
	if size == 0 {
		var probe [1]byte
		_, err := io.ReadFull(r.in, probe[:])
		if err != io.EOF {
			if err == nil {
				return errors.New("trailing Ultra Parano data")
			}
			return err
		}
		r.done = true
		_ = r.Close()
		return nil
	}
	r.pending = plain
	return nil
}

func (r *Reader) Finish() error {
	defer r.Close()
	_, err := io.Copy(io.Discard, r)
	return err
}

// Close discards buffered plaintext. It does not authenticate unfinished data;
// callers must use Finish before publishing decrypted output.
func (r *Reader) Close() error {
	r.closed = true
	if r.releaseBuffer != nil {
		r.releaseBuffer()
		r.releaseBuffer = nil
	}
	r.pending = nil
	r.aead = nil
	r.in = nil
	return nil
}
