package update

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/crdffrance/KyberVault/internal/privatefs"
)

// Apply is called by a separate copy of the running executable after the user
// approved installation. It authenticates the staged files again before use.
func Apply(dir, target, platform, tag, current string, build uint64) error {
	return ApplyForChannel(dir, target, platform, tag, current, build, "")
}

// ApplyForChannel repeats the signed package and channel checks in the update
// helper after the application has closed.
func ApplyForChannel(dir, target, platform, tag, current string, build uint64, preference string) error {
	m, a, err := VerifyFiles(dir, platform)
	if err != nil {
		return err
	}
	if m.Tag != tag {
		return errors.New("the staged update has a different release tag")
	}
	if !NewerForChannel(current, build, m, preference) {
		return errors.New("the staged update is not newer than this installation")
	}
	resolved, err := filepath.EvalSymlinks(target)
	if err != nil {
		return err
	}
	if resolved != target {
		return errors.New("update target is a symlink")
	}
	packagePath := filepath.Join(dir, a.Name)
	if platform == "linux-amd64-deb" {
		if target != "/usr/bin/kybervault" {
			return errors.New("unexpected Debian installation path")
		}
		if err := installDebianPackage(packagePath, a); err != nil {
			return fmt.Errorf("Debian package installation failed: %w", err)
		}
		return exec.Command(target).Start()
	}
	parent := filepath.Dir(target)
	stage, err := privatefs.TempDir(parent, ".kybervault-update-")
	if err != nil {
		return err
	}
	keepStage := false
	defer func() {
		if !keepStage {
			_ = os.RemoveAll(stage)
		}
	}()
	var replacement string
	if platform == "windows-amd64" {
		if !strings.EqualFold(filepath.Ext(target), ".exe") {
			return errors.New("unexpected Windows executable path")
		}
		replacement = filepath.Join(stage, "KyberVault.exe")
	}
	snapshotPath := replacement
	if snapshotPath == "" {
		snapshotPath = filepath.Join(stage, "verified-package")
	}
	snapshot, err := copyVerifiedPackage(packagePath, snapshotPath, a)
	if err != nil {
		return err
	}
	defer snapshot.Close()
	if strings.HasPrefix(platform, "macos-") {
		if filepath.Base(target) != "KyberVault.app" {
			return errors.New("unexpected macOS application path")
		}
		replacement, err = extractPackage(snapshot, stage, "KyberVault.app")
		if err != nil {
			return err
		}
		if err := exec.Command("/usr/bin/codesign", "--verify", "--deep", "--strict", replacement).Run(); err != nil {
			return fmt.Errorf("the macOS application bundle signature is invalid: %w", err)
		}
	} else if platform == "linux-amd64" {
		if filepath.Base(target) != "kybervault" {
			return errors.New("unexpected Linux executable path")
		}
		root := "KyberVault-" + m.Tag + "-linux-amd64"
		if _, err := extractPackage(snapshot, stage, root); err != nil {
			return err
		}
		replacement = filepath.Join(stage, root, "kybervault")
	} else if platform != "windows-amd64" {
		return errors.New("unsupported package platform")
	}
	if err := snapshot.Close(); err != nil {
		return err
	}
	info, err := os.Stat(replacement)
	if err != nil || (strings.HasPrefix(platform, "macos-") && !info.IsDir()) ||
		(!strings.HasPrefix(platform, "macos-") && !info.Mode().IsRegular()) ||
		(platform == "linux-amd64" && info.Mode()&0o111 == 0) {
		return errors.New("the update package has no executable application")
	}
	// The old process needs time to release its executable on Windows.
	backup := filepath.Join(stage, "previous-installation")
	var renameErr error
	for i := 0; i < 60; i++ {
		renameErr = os.Rename(target, backup)
		if renameErr == nil {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if renameErr != nil {
		return fmt.Errorf("cannot replace the current installation: %w", renameErr)
	}
	if err := os.Rename(replacement, target); err != nil {
		if rollbackErr := os.Rename(backup, target); rollbackErr != nil {
			keepStage = true
			return fmt.Errorf("installation failed: %v; rollback failed: %w (previous installation kept at %q)", err, rollbackErr, backup)
		}
		return err
	}
	if runtime.GOOS == "darwin" {
		return exec.Command("/usr/bin/open", "-a", target).Start()
	}
	return exec.Command(target).Start()
}

// Launch copies the current executable to a private helper so the installed
// executable can be replaced after the GUI process exits.
func Launch(dir, executable, platform, tag string) error {
	return LaunchForChannel(dir, executable, platform, tag, "")
}

// LaunchForChannel forwards the user's channel choice to the verified update
// helper, which independently enforces it before replacing the installation.
func LaunchForChannel(dir, executable, platform, tag, preference string) error {
	m, _, err := VerifyFiles(dir, platform)
	if err != nil || m.Tag != tag {
		return errors.New("the staged update could not be authenticated")
	}
	target := executable
	if strings.HasPrefix(platform, "macos-") {
		marker := string(filepath.Separator) + "KyberVault.app" + string(filepath.Separator) + "Contents" + string(filepath.Separator) + "MacOS" + string(filepath.Separator)
		index := strings.Index(executable, marker)
		if index < 0 {
			return errors.New("KyberVault is not running from its application bundle")
		}
		target = executable[:index+len(string(filepath.Separator)+"KyberVault.app")]
	}
	if platform == "linux-amd64-deb" {
		if info, err := os.Stat("/usr/bin/pkexec"); err != nil || !info.Mode().IsRegular() || info.Mode()&0o111 == 0 {
			return errors.New("pkexec is required to install Debian updates")
		}
	} else {
		check, err := os.MkdirTemp(filepath.Dir(target), ".kybervault-update-check-")
		if err != nil {
			return fmt.Errorf("installation directory is not writable: %w", err)
		}
		os.Remove(check)
	}
	helper := filepath.Join(dir, "update-helper")
	if runtime.GOOS == "windows" {
		helper += ".exe"
	}
	if err := copyRegular(executable, helper, 0o700); err != nil {
		return err
	}
	command := exec.Command(helper, "--apply-update", "--update-dir", dir, "--update-target", target,
		"--update-platform", platform, "--update-tag", tag, "--update-channel", preference)
	return command.Start()
}

func copyRegular(from, to string, mode os.FileMode) error {
	input, err := os.Open(from)
	if err != nil {
		return err
	}
	defer input.Close()
	info, err := input.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return errors.New("update source is not a regular file")
	}
	output, err := os.OpenFile(to, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(output, input)
	closeErr := output.Close()
	if copyErr != nil {
		return copyErr
	}
	return closeErr
}

// copyVerifiedPackage authenticates the bytes that the installer can use.
// The caller owns the returned descriptor, positioned at the start of the copy.
func copyVerifiedPackage(source, destination string, asset Asset) (*os.File, error) {
	input, err := os.Open(source)
	if err != nil {
		return nil, err
	}
	defer input.Close()
	info, err := input.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() != asset.Size {
		return nil, errors.New("staged package is unavailable or has the wrong size")
	}
	file, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o700)
	if err != nil {
		return nil, err
	}
	if err := verifyPackageBytes(file, input, asset); err != nil {
		file.Close()
		return nil, err
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}

func extractPackage(file io.Reader, destination, root string) (string, error) {
	compressed, err := gzip.NewReader(file)
	if err != nil {
		return "", err
	}
	defer compressed.Close()
	reader := tar.NewReader(compressed)
	confined, err := os.OpenRoot(destination)
	if err != nil {
		return "", err
	}
	defer confined.Close()
	var total int64
	entries := 0
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", err
		}
		entries++
		if entries > 10000 || header.Size < 0 || header.Size > 1<<30 || total+header.Size > 1<<30 {
			return "", errors.New("update archive exceeds extraction limits")
		}
		total += header.Size
		name := filepath.Clean(header.Name)
		if filepath.IsAbs(name) || name != root && !strings.HasPrefix(name, root+string(filepath.Separator)) {
			return "", errors.New("unsafe update archive path")
		}
		switch header.Typeflag {
		case tar.TypeDir:
			if err := confined.MkdirAll(name, 0o755); err != nil {
				return "", err
			}
		case tar.TypeReg, tar.TypeRegA:
			if err := confined.MkdirAll(filepath.Dir(name), 0o755); err != nil {
				return "", err
			}
			mode := os.FileMode(0o644)
			if header.Mode&0o111 != 0 {
				mode = 0o755
			}
			out, err := confined.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
			if err != nil {
				return "", err
			}
			_, copyErr := io.CopyN(out, reader, header.Size)
			closeErr := out.Close()
			if copyErr != nil || closeErr != nil {
				return "", errors.New("could not extract update archive")
			}
		default:
			return "", errors.New("update archive contains an unsupported entry")
		}
	}
	return filepath.Join(destination, root), nil
}
