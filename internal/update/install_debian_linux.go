//go:build linux

package update

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
)

// The privileged process reads only stdin from the unprivileged updater. It
// copies those bytes into a root-private directory, checks the digest and size
// from the signed manifest there, then hands that immutable copy to dpkg.
// Neither a symlink swap nor an in-place change to the user-owned download can
// make dpkg consume bytes that the privileged process did not verify.
const debianInstallScript = `set -eu
work=$(/usr/bin/mktemp -d "$4/kybervault-update.XXXXXXXX")
pkg="$work/package.deb"
cleanup() {
    /usr/bin/rm -f -- "$pkg"
    /usr/bin/rmdir -- "$work"
}
trap cleanup 0
/usr/bin/cat > "$pkg"
size=$(/usr/bin/stat -c %s -- "$pkg")
[ "$size" = "$2" ] || { echo 'update package size mismatch' >&2; exit 1; }
digest=$(/usr/bin/sha256sum -- "$pkg")
[ "${digest%% *}" = "$1" ] || { echo 'update package digest mismatch' >&2; exit 1; }
"$3" -i -- "$pkg"
`

func installDebianPackage(packagePath string, asset Asset) error {
	return installDebianWith(packagePath, asset, "/usr/bin/dpkg", "/var/tmp", true)
}

func installDebianWith(packagePath string, asset Asset, installer, tempRoot string, elevated bool) error {
	if asset.Size <= 0 || asset.Size > maxPackage {
		return errors.New("invalid signed package size")
	}
	file, err := os.Open(packagePath)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return errors.New("update package is not a regular file")
	}
	args := []string{"-c", debianInstallScript, "kybervault-update", asset.SHA256, strconv.FormatInt(asset.Size, 10), installer, tempRoot}
	command := "/bin/sh"
	if elevated {
		command = "/usr/bin/pkexec"
		args = append([]string{"/bin/sh"}, args...)
	}
	cmd := exec.Command(command, args...)
	cmd.Stdin = io.LimitReader(file, asset.Size+1)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("privileged package copy or installation failed: %w", err)
	}
	return nil
}
