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

func expandedArchiveLimit(ciphertextSize int64) int64 {
	// RFC 1951 permits a match of 258 bytes per pair of Huffman codes,
	// each at least one bit. This bounds the ratio at 1032 bytes per byte.
	const ratio = 1032
	const slack = 64 << 20
	if ciphertextSize > (math.MaxInt64-slack)/ratio {
		return maxExpandedArchive
	}
	return min(maxExpandedArchive, max(1<<30, ciphertextSize*ratio+slack))
}

func expandedArchiveError() error {
	return l10n.NewError("archive décompressée trop volumineuse", "decompressed archive is too large")
}

// openPayload accepts legacy TAR streams and the optional compressed payload.
// finish drains the decompressor and then the encrypted stream, so the final
// authentication tags are always checked before publication.
func openPayload(plain io.Reader, ciphertextSize int64) (io.Reader, func() error, func() error, error) {
	buffered := bufio.NewReader(plain)
	prefix, err := buffered.Peek(len(compressedPayloadMagic))
	if err != nil {
		return nil, nil, nil, err
	}
	if !bytes.Equal(prefix, compressedPayloadMagic[:]) {
		return buffered, func() error { return verifyArchiveEnd(buffered) }, func() error { return nil }, nil
	}
	if _, err := buffered.Discard(len(compressedPayloadMagic)); err != nil {
		return nil, nil, nil, err
	}
	decompressed, err := zlib.NewReader(buffered)
	if err != nil {
		return nil, nil, nil, err
	}
	// This limits decompression bombs without penalizing highly compressible
	// archives. It also permits 400 GiB archives with a 400 MiB ciphertext.
	bounded := &io.LimitedReader{R: decompressed, N: expandedArchiveLimit(ciphertextSize) + 1}
	finish := func() error {
		drainErr := verifyArchiveEnd(bounded)
		if bounded.N == 0 {
			return errors.Join(drainErr, expandedArchiveError())
		}
		if drainErr != nil {
			return drainErr
		}
		return verifyArchiveEnd(buffered)
	}
	return bounded, finish, decompressed.Close, nil
}
