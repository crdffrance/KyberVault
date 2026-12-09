// Package parano implements the fixed RFC 9580 outer envelope of Parano files.
package parano

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/ProtonMail/go-crypto/openpgp/s2k"
	openpgp "github.com/ProtonMail/go-crypto/openpgp/v2"
	"github.com/crdffrance/KyberVault/internal/memoryguard"
)

const (
	skeskTag   = 0xc3 // Symmetric-Key Encrypted Session Key, tag 3.
	seipdTag   = 0xd2 // Symmetrically Encrypted and Integrity Protected Data, tag 18.
	literalTag = 0xcb // Literal Data, tag 11.

	argonMemoryExponent = 16 // Memory is encoded in KiB.
	argonPasses         = 3
	argonParallelism    = 4
	aeadChunkExponent   = 10 // OpenPGP encodes chunk size as 1 << (exponent + 6).

	argonSpecifierSize = 1 + s2k.Argon2SaltSize + 3 // Type, salt, passes, lanes, memory.
	gcmIVSize          = 12
	gcmTagSize         = 16
	aes256KeySize      = 32
	skeskParameterSize = 3 + argonSpecifierSize + gcmIVSize
	skeskBodySize      = 2 + skeskParameterSize + aes256KeySize + gcmTagSize
	skeskPacketSize    = 2 + skeskBodySize
	argonCostOffset    = 2 + 5 + 1 + s2k.Argon2SaltSize // Packet header, SKESK fields, S2K type, salt.
	seipdHeaderSize    = 4 + 32                         // Version, cipher, mode, chunk exponent, salt.
)

// ErrUnsupportedProfile means the incoming packet structure or algorithms did
// not match the fixed Parano profile.
var ErrUnsupportedProfile = errors.New("unsupported Parano OpenPGP profile")

// IsHeader reports whether prefix starts with the expected OpenPGP packet tag.
// NewReader validates the complete profile.
func IsHeader(prefix []byte) bool {
	return len(prefix) > 0 && prefix[0] == skeskTag
}

// ValidateHeader checks the fixed Parano profile without unlocking the
// envelope or authenticating its contents. It consumes a bounded prefix of r.
func ValidateHeader(r io.Reader) error {
	const maxHeaderSize = skeskPacketSize + 6 + seipdHeaderSize
	return validateHeader(bufio.NewReaderSize(r, maxHeaderSize))
}

// NewWriter writes the outer envelope. Close must succeed before publishing the
// output. The writer does not close w.
func NewWriter(w io.Writer, phrase string) (io.WriteCloser, error) {
	if phrase == "" {
		return nil, errors.New("Parano passphrase is empty")
	}
	password, releasePassword := memoryguard.Buffer(len(phrase))
	defer releasePassword()
	copy(password, phrase)
	config := &packet.Config{
		DefaultCipher:          packet.CipherAES256,
		DefaultCompressionAlgo: packet.CompressionNone,
		AEADConfig: &packet.AEADConfig{
			DefaultMode: packet.AEADModeGCM,
			ChunkSize:   1 << (aeadChunkExponent + 6),
		},
		S2KConfig: &s2k.Config{
			S2KMode: s2k.Argon2S2K,
			Argon2Config: &s2k.Argon2Config{
				NumberOfPasses:      argonPasses,
				DegreeOfParallelism: argonParallelism,
				Memory:              1 << argonMemoryExponent,
			},
		},
	}
	return openpgp.SymmetricallyEncrypt(w, password, nil, config)
}

// Reader yields the contents of the envelope's single binary Literal Data
// packet. Call Finish before using or publishing the recovered contents.
type Reader struct {
	source    *bufio.Reader
	seipd     io.ReadCloser
	decrypted *bufio.Reader
	literal   io.Reader
	readErr   error
	finished  bool
	finishErr error
}

// NewReader accepts only the RFC 9580 profile emitted by NewWriter. It checks
// the incoming suite and KDF cost before any passphrase derivation.
func NewReader(r io.Reader, phrase string) (*Reader, error) {
	if phrase == "" {
		return nil, errors.New("Parano passphrase is empty")
	}
	source := bufio.NewReader(r)
	if err := validateHeader(source); err != nil {
		return nil, err
	}
	keyPacket, err := packet.Read(source)
	if err != nil {
		return nil, fmt.Errorf("read Parano session key packet: %w", err)
	}
	skesk, ok := keyPacket.(*packet.SymmetricKeyEncrypted)
	if !ok {
		return nil, ErrUnsupportedProfile
	}
	dataPacket, err := packet.Read(source)
	if err != nil {
		return nil, fmt.Errorf("read Parano data packet: %w", err)
	}
	seipdPacket, ok := dataPacket.(*packet.SymmetricallyEncrypted)
	if !ok {
		return nil, ErrUnsupportedProfile
	}

	password, releasePassword := memoryguard.Buffer(len(phrase))
	defer releasePassword()
	copy(password, phrase)
	key, cipher, err := skesk.Decrypt(password)
	if err != nil {
		return nil, fmt.Errorf("unlock Parano session key: %w", err)
	}
	sessionKey, releaseKey := memoryguard.Buffer(len(key))
	defer releaseKey()
	copy(sessionKey, key)
	clear(key)
	seipd, err := seipdPacket.Decrypt(cipher, sessionKey)
	if err != nil {
		return nil, fmt.Errorf("open Parano data packet: %w", err)
	}
	decrypted := bufio.NewReader(seipd)
	tag, err := decrypted.Peek(1)
	if err != nil {
		return nil, fmt.Errorf("read Parano literal packet tag: %w", err)
	}
	if tag[0] != literalTag {
		return nil, ErrUnsupportedProfile
	}
	literalPacket, err := packet.Read(decrypted)
	if err != nil {
		return nil, fmt.Errorf("read Parano literal packet: %w", err)
	}
	literal, ok := literalPacket.(*packet.LiteralData)
	if !ok || !literal.IsBinary {
		return nil, ErrUnsupportedProfile
	}
	return &Reader{source: source, seipd: seipd, decrypted: decrypted, literal: literal.Body}, nil
}

// validateHeader checks only the bounded initial packet headers. The library
// parses the same bytes afterward. Its S2K decoder accepts the full RFC cost
// range, which is much larger than this application's fixed resource limit.
func validateHeader(source *bufio.Reader) error {
	prefix, err := source.Peek(skeskPacketSize + 2)
	if err != nil {
		return fmt.Errorf("read Parano OpenPGP header: %w", err)
	}
	skeskPrefix := []byte{
		skeskTag, byte(skeskBodySize), 6, byte(skeskParameterSize),
		byte(packet.CipherAES256), byte(packet.AEADModeGCM), byte(argonSpecifierSize), byte(s2k.Argon2S2K),
	}
	argonCosts := []byte{argonPasses, argonParallelism, argonMemoryExponent}
	if !bytes.HasPrefix(prefix, skeskPrefix) || !bytes.Equal(prefix[argonCostOffset:argonCostOffset+len(argonCosts)], argonCosts) {
		return ErrUnsupportedProfile
	}
	if prefix[skeskPacketSize] != seipdTag {
		return ErrUnsupportedProfile
	}

	// The new-format packet length is one, two or five octets. A partial
	// first segment must contain at least 512 bytes (RFC 9580 section 4.2.1.4).
	firstLength := prefix[skeskPacketSize+1]
	bodyOffset := skeskPacketSize + 2
	switch {
	case firstLength < 192:
		if firstLength < seipdHeaderSize {
			return ErrUnsupportedProfile
		}
	case firstLength < 224:
		bodyOffset++
	case firstLength == 255:
		bodyOffset += 4
	case firstLength < 224+9:
		return ErrUnsupportedProfile
	}
	prefix, err = source.Peek(bodyOffset + seipdHeaderSize)
	if err != nil {
		return fmt.Errorf("read Parano encrypted data header: %w", err)
	}
	if firstLength == 255 && binary.BigEndian.Uint32(prefix[skeskPacketSize+2:bodyOffset]) < seipdHeaderSize {
		return ErrUnsupportedProfile
	}
	seipdPrefix := []byte{2, byte(packet.CipherAES256), byte(packet.AEADModeGCM), aeadChunkExponent}
	if !bytes.HasPrefix(prefix[bodyOffset:], seipdPrefix) {
		return ErrUnsupportedProfile
	}
	return nil
}

func (r *Reader) Read(p []byte) (int, error) {
	if r.finished {
		if r.finishErr != nil {
			return 0, r.finishErr
		}
		return 0, io.EOF
	}
	if r.readErr != nil {
		return 0, r.readErr
	}
	n, err := r.literal.Read(p)
	if err != nil && err != io.EOF {
		r.readErr = err
	}
	return n, err
}

// Finish checks the literal packet was consumed, the SEIPD final tag is valid,
// and there are no trailing inner or outer bytes. Call it after copying the
// Reader to EOF or after the consuming age reader reaches its authenticated EOF.
func (r *Reader) Finish() error {
	if !r.finished {
		r.finishErr = r.finish()
		r.finished = true
	}
	return r.finishErr
}

func (r *Reader) finish() error {
	if r.readErr != nil {
		return r.readErr
	}
	if err := expectEOF(r.literal); err != nil {
		return fmt.Errorf("finish Parano literal packet: %w", err)
	}
	if err := expectEOF(r.decrypted); err != nil {
		return fmt.Errorf("finish Parano encrypted data: %w", err)
	}
	if err := r.seipd.Close(); err != nil {
		return fmt.Errorf("verify Parano final tag: %w", err)
	}
	if err := expectEOF(r.source); err != nil {
		return fmt.Errorf("finish Parano file: %w", err)
	}
	return nil
}

func expectEOF(r io.Reader) error {
	var probe [1]byte
	_, err := io.ReadFull(r, probe[:])
	if err == io.EOF {
		return nil
	}
	if err != nil {
		return err
	}
	return errors.New("unexpected trailing data")
}
