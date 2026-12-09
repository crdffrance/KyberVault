//go:build darwin && !cgo

package privatefs

import (
	"errors"
	"os"
)

func removeInheritedACL(_ *os.Root, _ string) error {
	return errors.New("private directories on macOS require cgo ACL support")
}
