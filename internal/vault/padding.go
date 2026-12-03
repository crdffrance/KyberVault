package vault

import (
	"context"
	"errors"
	"io"
	"math"
)

// Padding is placed after the TAR end markers, inside the authenticated age
// payload. It changes no file in the TAR and is checked as zeroes on restore.
type countingWriter struct {
	writer io.Writer
	size   int64
}

func (w *countingWriter) Write(p []byte) (int, error) {
	n, err := w.writer.Write(p)
	w.size += int64(n)
	if n != len(p) && err == nil {
		err = io.ErrShortWrite
	}
	return n, err
}

func paddingQuantum(size int64) int64 {
	switch {
	case size < 1<<20:
		return 64 << 10
	case size < 64<<20:
		return 1 << 20
	default:
		return 16 << 20
	}
}

func writePadding(ctx context.Context, w *countingWriter) error {
	quantum := paddingQuantum(w.size)
	if w.size > math.MaxInt64-(quantum-1) {
		return errors.New("vault is too large to pad")
	}
	target := (w.size + quantum - 1) / quantum * quantum
	var zero [32 * 1024]byte
	for w.size < target {
		if err := ctx.Err(); err != nil {
			return err
		}
		length := min(int64(len(zero)), target-w.size)
		if _, err := w.Write(zero[:length]); err != nil {
			return err
		}
	}
	return nil
}
