// update-sign creates the detached ML-DSA-65 signature used by KyberVault's updater.
package main

import (
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/crdffrance/KyberVault/internal/memoryguard"
	"github.com/crdffrance/KyberVault/internal/update"
)

func main() {
	memoryguard.ProtectProcess()
	tag := flag.String("tag", "", "release tag")
	generation := flag.Uint64("generation", 0, "GitHub Actions run number")
	dir := flag.String("dist", "dist", "package directory")
	flag.Parse()
	if err := sign(*tag, *generation, *dir); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func sign(tag string, generation uint64, dir string) error {
	encoded := os.Getenv("UPDATE_SIGNING_SEED")
	if err := os.Unsetenv("UPDATE_SIGNING_SEED"); err != nil {
		return err
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	encoded = ""
	defer clear(seed)
	if err != nil || len(seed) != mldsa.PrivateKeySize {
		return errors.New("UPDATE_SIGNING_SEED must contain a base64-encoded ML-DSA-65 seed")
	}
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		return err
	}
	m := update.Manifest{Format: 1, Tag: tag, Generation: generation}
	platforms := []struct{ platform, suffix string }{
		{"windows-amd64", "-windows-amd64.exe"},
		{"macos-amd64", "-macos-amd64-unsigned.tar.gz"},
		{"macos-arm64", "-macos-arm64-unsigned.tar.gz"},
		{"linux-amd64-deb", "-linux-amd64.deb"},
		{"linux-amd64", "-linux-amd64.tar.gz"},
	}
	for _, item := range platforms {
		name := "KyberVault-" + tag + item.suffix
		f, err := os.Open(filepath.Join(dir, name))
		if err != nil {
			return err
		}
		info, err := f.Stat()
		if err != nil || !info.Mode().IsRegular() {
			f.Close()
			return errors.New("update package is not a regular file: " + name)
		}
		h := sha256.New()
		n, err := io.Copy(h, f)
		f.Close()
		if err != nil {
			return err
		}
		m.Assets = append(m.Assets, update.Asset{Platform: item.platform, Name: name, Size: n, SHA256: hex.EncodeToString(h.Sum(nil))})
	}
	if err := m.Validate(); err != nil {
		return err
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	signature, err := key.SignDeterministic(raw, &mldsa.Options{Context: "KyberVault update manifest v1"})
	if err != nil {
		return err
	}
	if _, err := update.Verify(raw, []byte(base64.StdEncoding.EncodeToString(signature))); err != nil {
		return errors.New("signing key does not match the public key pinned in the updater")
	}
	if err := os.WriteFile(filepath.Join(dir, update.ManifestName), raw, 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, update.SignatureName), []byte(base64.StdEncoding.EncodeToString(signature)+"\n"), 0o644)
}
