//go:build !linux

package update

import "errors"

func installDebianPackage(string, Asset) error {
	return errors.New("Debian package installation is only available on Linux")
}
