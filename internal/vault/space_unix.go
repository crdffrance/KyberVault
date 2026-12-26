//go:build darwin || linux

package vault

import (
	"errors"
	"math"

	"golang.org/x/sys/unix"
)

func availableBytes(directory string) (int64, error) {
	var stat unix.Statfs_t
	if err := unix.Statfs(directory, &stat); err != nil {
		return 0, err
	}
	if stat.Bsize <= 0 {
		return 0, errors.New("unknown filesystem block size")
	}
	// Exclude blocks reserved for the system. Bound the multiplication
	// before converting a large filesystem's free space to signed bytes.
	blockSize := int64(stat.Bsize)
	if uint64(stat.Bavail) > uint64(math.MaxInt64/blockSize) {
		return math.MaxInt64, nil
	}
	return int64(stat.Bavail) * blockSize, nil
}

func diskFull(err error) bool {
	return errors.Is(err, unix.ENOSPC) || errors.Is(err, unix.EDQUOT)
}
