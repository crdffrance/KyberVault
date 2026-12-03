package vault

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const sourceReadFlags = 0

func isLink(info fs.FileInfo) bool {
	attributes, ok := info.Sys().(*syscall.Win32FileAttributeData)
	return info.Mode()&fs.ModeSymlink != 0 || (ok && attributes.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0)
}

func mkdirPrivate(_ *os.Root, parentPath, name string) error {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	descriptor, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;" + user.User.Sid.String() + ")")
	if err != nil {
		return err
	}
	attributes := windows.SecurityAttributes{SecurityDescriptor: descriptor}
	attributes.Length = uint32(unsafe.Sizeof(attributes))
	target, err := extendedPath(filepath.Join(parentPath, name))
	if err != nil {
		return err
	}
	return windows.CreateDirectory(target, &attributes)
}

func renameExclusive(s *stage) error {
	source, err := extendedPath(filepath.Join(s.parentPath, s.name, payloadName))
	if err != nil {
		return err
	}
	target, err := extendedPath(filepath.Join(s.parentPath, s.target))
	if err != nil {
		return err
	}
	return windows.MoveFileEx(source, target, windows.MOVEFILE_WRITE_THROUGH)
}

func extendedPath(name string) (*uint16, error) {
	switch {
	case strings.HasPrefix(name, "\\\\?\\"):
	case strings.HasPrefix(name, "\\\\"):
		name = "\\\\?\\UNC\\" + strings.TrimPrefix(name, "\\\\")
	default:
		name = "\\\\?\\" + name
	}
	return windows.UTF16PtrFromString(name)
}
