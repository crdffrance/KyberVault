package vault

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"errors"
	"io"
	"math"

	"github.com/crdffrance/KyberVault/internal/l10n"
)

// The leading non-UTF-8 byte cannot occur in a valid legacy TAR member name.
// The marker is inside the authenticated encryption envelope.
var compressedPayloadMagic = [8]byte{0x89, 'K', 'V', 'Z', 'L', 'I', 'B', 1}

const maxExpandedArchive = int64(16) << 40

// openPayload accepts legacy TAR streams and the optional compressed payload.
// finish drains the decompressor and then the encrypted stream, so the final
// authentication tags are always checked before publication.
func openPayload(plain io.Reader, ciphertextSize int64) (io.Reader, func() error, error) {
	buffered := bufio.NewReader(plain)
	prefix, err := buffered.Peek(len(compressedPayloadMagic))
	if err != nil {
		return nil, nil, err
	}
	if !bytes.Equal(prefix, compressedPayloadMagic[:]) {
		return buffered, func() error { return verifyArchiveEnd(buffered) }, nil
	}
	if _, err := buffered.Discard(len(compressedPayloadMagic)); err != nil {
		return nil, nil, err
	}
	decompressed, err := zlib.NewReader(buffered)
	if err != nil {
		return nil, nil, err
	}
	// This limits decompression bombs without penalizing highly compressible
	// archives. It also permits 400 GiB archives with a 400 MiB ciphertext.
	limit := int64(1) << 30
	if ciphertextSize > 0 {
		if ciphertextSize > (math.MaxInt64-(64<<20))/1024 {
			limit = maxExpandedArchive
		} else {
			limit = max(limit, ciphertextSize*1024+(64<<20))
		}
	}
	limit = min(limit, maxExpandedArchive)
	bounded := &io.LimitedReader{R: decompressed, N: limit + 1}
	finish := func() error {
		drainErr := verifyArchiveEnd(bounded)
		if bounded.N == 0 {
			drainErr = errors.Join(drainErr, l10n.NewError("archive décompressée trop volumineuse", "decompressed archive is too large"))
		}
		return errors.Join(drainErr, decompressed.Close(), verifyArchiveEnd(buffered))
	}
	return bounded, finish, nil
}
