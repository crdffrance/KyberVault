//go:build !windows

package privatefs

import (
	"errors"
	"os"
)

func Mkdir(parent *os.Root, _ string, name string) error {
	if err := parent.Mkdir(name, 0o700); err != nil {
		return err
	}
	info, err := parent.Lstat(name)
	if err != nil {
		return errors.Join(err, parent.Remove(name))
	}
	if !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		err := errors.New("the filesystem did not create an owner-only directory")
		return errors.Join(err, parent.Remove(name))
	}
	if err := removeInheritedACL(parent, name); err != nil {
		return errors.Join(err, parent.Remove(name))
	}
	return nil
}
