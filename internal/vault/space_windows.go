package vault

import (
	"errors"
	"math"
	"strings"

	"github.com/crdffrance/KyberVault/internal/privatefs"
	"golang.org/x/sys/windows"
)

func availableBytes(directory string) (int64, error) {
	// UNC share roots require a trailing backslash.
	path, err := privatefs.ExtendedPath(strings.TrimRight(directory, "\\") + "\\")
	if err != nil {
		return 0, err
	}
	var available uint64
	if err := windows.GetDiskFreeSpaceEx(path, &available, nil, nil); err != nil {
		return 0, err
	}
	return int64(min(available, math.MaxInt64)), nil
}

func diskFull(err error) bool {
	return errors.Is(err, windows.ERROR_DISK_FULL) ||
		errors.Is(err, windows.ERROR_HANDLE_DISK_FULL) ||
		errors.Is(err, windows.ERROR_DISK_QUOTA_EXCEEDED)
}
