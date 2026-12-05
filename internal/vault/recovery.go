package vault

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"os"

	"github.com/crdffrance/KyberVault/internal/l10n"
	"github.com/klauspost/reedsolomon"
)

const (
	recoveryFileName = "recovery.bin"
	dataShards       = 32
	parityShards     = 2
	shardSize        = 64 << 10
	stripeSize       = dataShards * shardSize
	hashSize         = 16
	recordSize       = (dataShards+parityShards)*hashSize + parityShards*shardSize
)

var recoveryMagic = [8]byte{'K', 'V', 'F', 'E', 'C', '0', '0', '1'}

func recoveryStripes(size int64) int64 { return (size-1)/stripeSize + 1 }

func newShards() [][]byte {
	shards := make([][]byte, dataShards+parityShards)
	for i := range shards {
		shards[i] = make([]byte, shardSize)
	}
	return shards
}

func writeRecovery(ctx context.Context, input io.Reader, size int64, output io.Writer) error {
	if size <= 0 {
		return errors.New("empty vault cannot have recovery data")
	}
	encoder, err := reedsolomon.New(dataShards, parityShards)
	if err != nil {
		return err
	}
	var header [16]byte
	copy(header[:8], recoveryMagic[:])
	binary.BigEndian.PutUint64(header[8:], uint64(size))
	if _, err := output.Write(header[:]); err != nil {
		return err
	}
	shards := newShards()
	metadata := make([]byte, (dataShards+parityShards)*hashSize)
	remaining := size
	for remaining > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		used := min(remaining, stripeSize)
		for i := range dataShards {
			clear(shards[i])
		}
		for i := range dataShards {
			start := int64(i * shardSize)
			if start >= used {
				break
			}
			length := min(int64(shardSize), used-start)
			if _, err := io.ReadFull(input, shards[i][:length]); err != nil {
				return l10n.Errorf("coffre modifié pendant la création de la correction : %w", "vault changed during recovery data creation: %w", err)
			}
		}
		if err := encoder.Encode(shards); err != nil {
			return err
		}
		for i, shard := range shards {
			digest := sha256.Sum256(shard)
			copy(metadata[i*hashSize:], digest[:hashSize])
		}
		if _, err := output.Write(metadata); err != nil {
			return err
		}
		for _, shard := range shards[dataShards:] {
			if _, err := output.Write(shard); err != nil {
				return err
			}
		}
		remaining -= used
	}
	var extra [1]byte
	if n, err := input.Read(extra[:]); n != 0 || err != io.EOF {
		return errors.New("vault changed during recovery data creation")
	}
	return nil
}

type recoveredReader struct {
	input     *partsReader
	parity    *os.File
	encoder   reedsolomon.Encoder
	shards    [][]byte
	metadata  []byte
	remaining int64
	buffer    []byte
	position  int
	finished  bool
}

func openRecovered(input *partsReader, size int64, name string) (*recoveredReader, error) {
	file, err := openLocalFile(name)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, err
	}
	if size <= 0 || recoveryStripes(size) > (int64(^uint64(0)>>1)-16)/recordSize || info.Size() != 16+recoveryStripes(size)*recordSize {
		file.Close()
		return nil, errors.New("invalid recovery sidecar size")
	}
	var header [16]byte
	if _, err := io.ReadFull(file, header[:]); err != nil {
		file.Close()
		return nil, err
	}
	if string(header[:8]) != string(recoveryMagic[:]) || binary.BigEndian.Uint64(header[8:]) != uint64(size) {
		file.Close()
		return nil, errors.New("recovery sidecar does not match this vault")
	}
	encoder, err := reedsolomon.New(dataShards, parityShards)
	if err != nil {
		file.Close()
		return nil, err
	}
	return &recoveredReader{input: input, parity: file, encoder: encoder, shards: newShards(), metadata: make([]byte, (dataShards+parityShards)*hashSize), remaining: size, buffer: make([]byte, 0, stripeSize)}, nil
}

func (r *recoveredReader) next() error {
	if r.remaining == 0 {
		if !r.finished {
			var extra [1]byte
			if n, err := r.input.Read(extra[:]); n != 0 || err != io.EOF {
				return errors.New("split vault length changed")
			}
			r.finished = true
		}
		return io.EOF
	}
	used := min(r.remaining, stripeSize)
	if _, err := io.ReadFull(r.parity, r.metadata); err != nil {
		return err
	}
	for i := range dataShards {
		clear(r.shards[i])
		start := int64(i * shardSize)
		if start >= used {
			continue
		}
		length := min(int64(shardSize), used-start)
		if _, err := io.ReadFull(r.input, r.shards[i][:length]); err != nil {
			return err
		}
	}
	for _, shard := range r.shards[dataShards:] {
		if _, err := io.ReadFull(r.parity, shard); err != nil {
			return err
		}
	}
	missing := 0
	for i, shard := range r.shards {
		digest := sha256.Sum256(shard)
		if !bytesEqual(digest[:hashSize], r.metadata[i*hashSize:(i+1)*hashSize]) {
			r.shards[i] = nil
			missing++
		}
	}
	if missing > parityShards {
		return l10n.NewError("trop de données altérées dans une bande du coffre", "too many damaged shards in a vault stripe")
	}
	if missing > 0 {
		if err := r.encoder.Reconstruct(r.shards); err != nil {
			return err
		}
	}
	for i, shard := range r.shards {
		digest := sha256.Sum256(shard)
		if !bytesEqual(digest[:hashSize], r.metadata[i*hashSize:(i+1)*hashSize]) {
			return l10n.NewError("correction du coffre non vérifiée", "vault repair could not be verified")
		}
	}
	// Restore allocated shards for the next stripe after reconstruction.
	for i := range r.shards {
		if len(r.shards[i]) != shardSize {
			return errors.New("invalid reconstructed shard")
		}
	}
	r.buffer = r.buffer[:0]
	for _, shard := range r.shards[:dataShards] {
		length := min(int64(len(shard)), used-int64(len(r.buffer)))
		if length <= 0 {
			break
		}
		r.buffer = append(r.buffer, shard[:length]...)
	}
	r.position = 0
	r.remaining -= used
	return nil
}

func (r *recoveredReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if r.position == len(r.buffer) {
		if err := r.next(); err != nil {
			return 0, err
		}
	}
	n := copy(p, r.buffer[r.position:])
	r.position += n
	return n, nil
}

func (r *recoveredReader) Close() error {
	return errors.Join(r.input.Close(), r.parity.Close())
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var value byte
	for i := range a {
		value |= a[i] ^ b[i]
	}
	return value == 0
}
