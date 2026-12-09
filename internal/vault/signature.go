package vault

import (
	"bufio"
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"strings"

	"filippo.io/age"
	"github.com/crdffrance/KyberVault/internal/memoryguard"
)

const (
	signingPublicPrefix = "kybervault-mldsa65-public-v1:"
	signingSecretPrefix = "kybervault-mldsa65-private-v1:"
	signatureVersion    = "kybervault-signature-v1"
	signatureContext    = "KyberVault archive SHA-512 v1"
	maxSignatureFile    = 16 * 1024
)

type signatureFile struct {
	Version   string `json:"version"`
	PublicKey string `json:"public_key"`
	Signature string `json:"signature"`
}

// SigningPublicFingerprint identifies a signing key that must be checked
// through a trusted channel before it is used to authenticate a vault.
func SigningPublicFingerprint(text string) (string, error) {
	key, err := parseSigningPublic(text)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(key.Bytes())
	encoded := strings.ToUpper(hex.EncodeToString(digest[:]))
	var groups []string
	for len(encoded) != 0 {
		groups = append(groups, encoded[:4])
		encoded = encoded[4:]
	}
	return strings.Join(groups, " "), nil
}

func signingPublic(key *mldsa.PublicKey) string {
	return signingPublicPrefix + base64.RawStdEncoding.EncodeToString(key.Bytes())
}

func parseSigningPublic(text string) (*mldsa.PublicKey, error) {
	text = strings.TrimSpace(text)
	if !strings.HasPrefix(text, signingPublicPrefix) {
		return nil, errors.New("invalid ML-DSA-65 public key")
	}
	encoded := strings.TrimPrefix(text, signingPublicPrefix)
	if len(encoded) != base64.RawStdEncoding.EncodedLen(mldsa.MLDSA65PublicKeySize) {
		return nil, errors.New("invalid ML-DSA-65 public key length")
	}
	decoded, err := base64.RawStdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	return mldsa.NewPublicKey(mldsa.MLDSA65(), decoded)
}

// GenerateSigningKey creates a passphrase-protected backup of an ML-DSA-65
// signing seed. It verifies the backup before publishing it.
func GenerateSigningKey(ctx context.Context, destination, phrase string) (public string, err error) {
	recipient, err := passphraseRecipient(phrase)
	if err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return "", err
	}
	seed := key.Bytes()
	defer clear(seed)
	parent, target, err := destinationPath(destination)
	if err != nil {
		return "", err
	}
	staging, err := newStage(parent, target)
	if err != nil {
		return "", err
	}
	defer staging.finish(&err)
	file, err := staging.file()
	if err != nil {
		return "", err
	}
	plaintext, release := memoryguard.Buffer(len(signingSecretPrefix) + base64.RawStdEncoding.EncodedLen(len(seed)) + 1)
	defer release()
	offset := copy(plaintext, signingSecretPrefix)
	base64.RawStdEncoding.Encode(plaintext[offset:len(plaintext)-1], seed)
	plaintext[len(plaintext)-1] = '\n'
	err = ageEncryptSigning(file, recipient, plaintext)
	if err == nil {
		err = file.Sync()
	}
	if err := errors.Join(err, file.Close()); err != nil {
		return "", err
	}
	backup, err := openRegular(staging.root, payloadName, nil)
	if err != nil {
		return "", err
	}
	restored, readErr := readSigningKey(ctx, backup, phrase)
	if err := errors.Join(readErr, backup.Close()); err != nil {
		return "", err
	}
	if !restored.PublicKey().Equal(key.PublicKey()) {
		return "", errors.New("the signing key backup does not match the generated key")
	}
	public = signingPublic(key.PublicKey())
	if err := staging.publish(ctx); err != nil {
		return "", err
	}
	return public, nil
}

func ageEncryptSigning(w io.Writer, recipient age.Recipient, plaintext []byte) error {
	encrypted, err := age.Encrypt(w, recipient)
	if err != nil {
		return err
	}
	_, writeErr := encrypted.Write(plaintext)
	return errors.Join(writeErr, encrypted.Close())
}

func loadSigningKey(ctx context.Context, name, phrase string) (*mldsa.PrivateKey, error) {
	file, err := openLocalFile(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if info.Size() > maxIdentityFile {
		return nil, errors.New("signing key backup is too large")
	}
	return readSigningKey(ctx, file, phrase)
}

func readSigningKey(ctx context.Context, input io.Reader, phrase string) (*mldsa.PrivateKey, error) {
	identity, err := passphraseIdentity(phrase)
	if err != nil {
		return nil, err
	}
	plain, err := age.Decrypt(ctxReader{ctx: ctx, reader: io.LimitReader(input, maxIdentityFile+1)}, restrictIdentity(ModePassphrase, identity))
	if err != nil {
		return nil, fmt.Errorf("open signing key backup: %w", err)
	}
	contents, release := memoryguard.Buffer(513)
	defer release()
	n, err := memoryguard.ReadSecret(plain, contents)
	if err != nil || n == len(contents) {
		return nil, errors.New("invalid signing key backup")
	}
	encoded, ok := bytes.CutPrefix(bytes.TrimSpace(contents[:n]), []byte(signingSecretPrefix))
	if !ok || len(encoded) != base64.RawStdEncoding.EncodedLen(mldsa.PrivateKeySize) {
		return nil, errors.New("invalid signing key backup")
	}
	seed, releaseSeed := memoryguard.Buffer(mldsa.PrivateKeySize)
	defer releaseSeed()
	if _, err := base64.RawStdEncoding.Decode(seed, encoded); err != nil {
		return nil, errors.New("invalid signing key backup")
	}
	return mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
}

// SignArchive publishes a detached .sig file beside a completed vault. A
// trusted copy of the public key is needed to verify the signer on restore.
func SignArchive(ctx context.Context, archive, keyFile, phrase string) (err error) {
	input, expectedSize, err := openVaultArchive(archive, true)
	if err != nil {
		return err
	}
	defer input.Close()
	var before fs.FileInfo
	if file, ok := input.(*os.File); ok {
		before, err = file.Stat()
		if err != nil {
			return err
		}
	}
	digest := sha512.New()
	count := &meter{ctx: ctx}
	reader := bufio.NewReader(io.TeeReader(count.reader(input), digest))
	if _, _, err := inspectEnvelope(reader); err != nil {
		return err
	}
	key, err := loadSigningKey(ctx, keyFile, phrase)
	if err != nil {
		return err
	}
	if _, err := io.Copy(io.Discard, reader); err != nil {
		return err
	}
	if count.progress.Processed != expectedSize {
		return errors.New("vault changed while it was being signed")
	}
	if file, ok := input.(*os.File); ok {
		after, err := file.Stat()
		if err != nil {
			return err
		}
		if before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
			return errors.New("vault changed while it was being signed")
		}
	}
	signature, err := key.Sign(nil, digest.Sum(nil), &mldsa.Options{Context: signatureContext})
	if err != nil {
		return err
	}
	content, err := json.Marshal(signatureFile{
		Version: signatureVersion, PublicKey: signingPublic(key.PublicKey()),
		Signature: base64.RawStdEncoding.EncodeToString(signature),
	})
	if err != nil {
		return err
	}
	parent, target, err := destinationPath(archive + ".sig")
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
	_, writeErr := file.Write(append(content, '\n'))
	if writeErr == nil {
		writeErr = file.Sync()
	}
	if err := errors.Join(writeErr, file.Close()); err != nil {
		return err
	}
	return staging.publish(ctx)
}

type signatureVerifier struct {
	digest    hash.Hash
	publicKey *mldsa.PublicKey
	signature []byte
}

func (s *signatureVerifier) finish() error {
	return mldsa.Verify(s.publicKey, s.digest.Sum(nil), s.signature, &mldsa.Options{Context: signatureContext})
}

// HasSignature reports whether a sidecar is present. A present sidecar is
// always enforced by Decrypt, including when it is malformed.
func HasSignature(archive string) (bool, error) {
	info, err := os.Lstat(archive + ".sig")
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() {
		return true, errors.New("signature sidecar is not a regular file")
	}
	return true, nil
}

func prepareSignature(archive, trustedPublic string) (*signatureVerifier, error) {
	present, err := HasSignature(archive)
	if err != nil {
		return nil, err
	}
	if !present {
		if trustedPublic != "" {
			return nil, errors.New("the required signature is missing")
		}
		return nil, nil
	}
	if trustedPublic == "" {
		return nil, errors.New("select the trusted signing public key to verify this vault")
	}
	trusted, err := parseSigningPublic(trustedPublic)
	if err != nil {
		return nil, err
	}
	file, err := openLocalFile(archive + ".sig")
	if err != nil {
		return nil, err
	}
	defer file.Close()
	contents, err := io.ReadAll(io.LimitReader(file, maxSignatureFile+1))
	if err != nil || len(contents) > maxSignatureFile {
		return nil, errors.New("invalid signature sidecar")
	}
	decoder := json.NewDecoder(bytes.NewReader(contents))
	decoder.DisallowUnknownFields()
	var envelope signatureFile
	if err := decoder.Decode(&envelope); err != nil {
		return nil, err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return nil, errors.New("extra data in signature sidecar")
	}
	if envelope.Version != signatureVersion || envelope.PublicKey != signingPublic(trusted) {
		return nil, errors.New("the signature does not match the trusted public key")
	}
	if len(envelope.Signature) != base64.RawStdEncoding.EncodedLen(mldsa.MLDSA65SignatureSize) {
		return nil, errors.New("invalid signature length")
	}
	signature, err := base64.RawStdEncoding.DecodeString(envelope.Signature)
	if err != nil {
		return nil, err
	}
	return &signatureVerifier{digest: sha512.New(), publicKey: trusted, signature: signature}, nil
}
