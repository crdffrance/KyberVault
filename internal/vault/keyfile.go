package vault

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"

	"github.com/crdffrance/KyberVault/internal/l10n"
	"github.com/crdffrance/KyberVault/internal/memoryguard"
)

var (
	keyFileMagic      = [8]byte{'K', 'V', 'K', 'E', 'Y', '0', '0', '1'}
	keyfileVaultMagic = [8]byte{0x89, 'K', 'V', 'K', 'F', '0', '0', '1'}
)

const keyFileBytes = 32

// GenerateKeyFile writes a new 256-bit secret file with private permissions.
// Losing this file makes keyfile-protected vaults irrecoverable.
func GenerateKeyFile(ctx context.Context, destination string) (err error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	parent, target, err := destinationPath(destination)
	if err != nil {
		return err
	}
	staging, err := newStage(parent, target)
	if err != nil {
		return err
	}
	defer staging.finish(&err)
	file, err := staging.file()
	if err != nil {
		return err
	}
	secret := make([]byte, keyFileBytes)
	secretLocked := memoryguard.Lock(secret)
	defer memoryguard.Clear(secret, secretLocked)
	if _, err := rand.Read(secret); err != nil {
		file.Close()
		return err
	}
	_, err = file.Write(keyFileMagic[:])
	if err == nil {
		_, err = file.Write(secret)
	}
	if err == nil {
		err = file.Sync()
	}
	if err := errors.Join(err, file.Close()); err != nil {
		return err
	}
	return staging.publish(ctx)
}

func effectiveKeyfilePhrase(phrase, name string) (string, error) {
	if phrase == "" {
		return "", l10n.NewError("saisissez une phrase secrète", "enter a passphrase")
	}
	file, err := openLocalFile(name)
	if err != nil {
		return "", err
	}
	defer file.Close()
	var contents [8 + keyFileBytes]byte
	contentsLocked := memoryguard.Lock(contents[:])
	defer memoryguard.Clear(contents[:], contentsLocked)
	if _, err := io.ReadFull(file, contents[:]); err != nil {
		return "", l10n.NewError("fichier-clé invalide", "invalid keyfile")
	}
	var extra [1]byte
	if n, err := file.Read(extra[:]); n != 0 || err != io.EOF || string(contents[:8]) != string(keyFileMagic[:]) {
		return "", l10n.NewError("fichier-clé invalide", "invalid keyfile")
	}
	mac := hmac.New(sha256.New, contents[8:])
	_, _ = mac.Write([]byte("KyberVault keyfile+passphrase v1\x00"))
	password := []byte(phrase)
	passwordLocked := memoryguard.Lock(password)
	defer memoryguard.Clear(password, passwordLocked)
	_, _ = mac.Write(password)
	return base64.RawStdEncoding.EncodeToString(mac.Sum(nil)), nil
}

func readKeyfileHeader(reader *bufio.Reader) (bool, error) {
	value, err := reader.Peek(len(keyfileVaultMagic))
	if err != nil {
		return false, err
	}
	if string(value) != string(keyfileVaultMagic[:]) {
		return false, nil
	}
	_, err = reader.Discard(len(keyfileVaultMagic))
	return true, err
}

// RequiresKeyFile reports whether the vault header requires a generated
// keyfile in addition to the passphrase.
func RequiresKeyFile(name string) (bool, error) {
	input, _, err := openVaultArchive(name, true)
	if err != nil {
		return false, err
	}
	defer input.Close()
	return readKeyfileHeader(bufio.NewReader(input))
}
