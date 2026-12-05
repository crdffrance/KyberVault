//go:build linux

package update

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestDebianInstallerChecksPrivateCopyBeforeInvokingPackageManager(t *testing.T) {
	root := t.TempDir()
	staging := filepath.Join(root, "staging")
	if err := os.Mkdir(staging, 0o700); err != nil {
		t.Fatal(err)
	}
	packagePath := filepath.Join(root, "download.deb")
	payload := []byte("signed dummy package")
	if err := os.WriteFile(packagePath, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(payload)
	asset := Asset{Size: int64(len(payload)), SHA256: hex.EncodeToString(digest[:])}
	installer := filepath.Join(root, "record-installer")
	script := "#!/bin/sh\n[ \"$1\" = '-i' ] && [ \"$2\" = '--' ] || exit 9\n/usr/bin/cat \"$3\" > \"$KYBERVAULT_TEST_INSTALLED\"\n"
	if err := os.WriteFile(installer, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	received := filepath.Join(root, "installed-copy")
	t.Setenv("KYBERVAULT_TEST_INSTALLED", received)
	if err := installDebianWith(packagePath, asset, installer, staging, false); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(received)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("installer received %q, %v", got, err)
	}
	entries, err := os.ReadDir(staging)
	if err != nil || len(entries) != 0 {
		t.Fatalf("private package copy was not cleaned: %d entries, %v", len(entries), err)
	}
	if err := os.Remove(received); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(packagePath, []byte("changed dummy package"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := installDebianWith(packagePath, asset, installer, staging, false); err == nil {
		t.Fatal("tampered package reached the installer")
	}
	if _, err := os.Stat(received); !os.IsNotExist(err) {
		t.Fatalf("installer ran for tampered package: %v", err)
	}
}
