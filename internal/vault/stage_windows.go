package vault

import (
	"io/fs"
	"path/filepath"
	"syscall"

	"github.com/crdffrance/KyberVault/internal/privatefs"
	"golang.org/x/sys/windows"
)

const sourceReadFlags = 0

func isLink(info fs.FileInfo) bool {
	attributes, ok := info.Sys().(*syscall.Win32FileAttributeData)
	return info.Mode()&fs.ModeSymlink != 0 || (ok && attributes.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0)
}

func renameExclusive(s *stage) error {
	source, err := privatefs.ExtendedPath(filepath.Join(s.parentPath, s.name, payloadName))
	if err != nil {
		return err
	}
	target, err := privatefs.ExtendedPath(filepath.Join(s.parentPath, s.target))
	if err != nil {
		return err
	}
	return windows.MoveFileEx(source, target, windows.MOVEFILE_WRITE_THROUGH)
}
