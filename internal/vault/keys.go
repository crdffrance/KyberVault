package vault

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strings"

	"filippo.io/age"
)

const (
	scryptWorkFactor = 18
	maxIdentityFile  = 64 * 1024
	maxIdentityText  = 4 * 1024
	wordCount        = 7776
	passphraseWords  = 10
)

//go:embed eff_large_wordlist.txt
var effWordlist string

var wordEntries = strings.Fields(effWordlist)

// GeneratePassphrase independently draws ten words using the OS CSPRNG.
func GeneratePassphrase() (string, error) {
	if len(wordEntries) != wordCount*2 {
		return "", errors.New("liste de mots interne invalide")
	}
	limit := big.NewInt(wordCount)
	words := make([]string, passphraseWords)
	for index := range words {
		choice, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return "", err
		}
		words[index] = wordEntries[2*choice.Int64()+1]
	}
	return strings.Join(words, " "), nil
}

func RecipientFingerprint(recipient string) (string, error) {
	key, err := parseRecipient(recipient)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256([]byte(key.String()))
	encoded := strings.ToUpper(hex.EncodeToString(digest[:]))
	groups := make([]string, 0, len(encoded)/4)
	for len(encoded) != 0 {
		groups = append(groups, encoded[:4])
		encoded = encoded[4:]
	}
	return strings.Join(groups, " "), nil
}

func parseRecipient(value string) (*age.HybridRecipient, error) {
	recipient, err := age.ParseHybridRecipient(strings.TrimSpace(value))
	if err != nil {
		return nil, errors.New("clé publique age hybride invalide")
	}
	return recipient, nil
}

func passphraseRecipient(phrase string) (*age.ScryptRecipient, error) {
	if phrase == "" {
		return nil, errors.New("saisissez une phrase secrète")
	}
	recipient, err := age.NewScryptRecipient(phrase)
	if err != nil {
		return nil, err
	}
	recipient.SetWorkFactor(scryptWorkFactor)
	return recipient, nil
}

func passphraseIdentity(phrase string) (*age.ScryptIdentity, error) {
	if phrase == "" {
		return nil, errors.New("saisissez une phrase secrète")
	}
	identity, err := age.NewScryptIdentity(phrase)
	if err != nil {
		return nil, err
	}
	identity.SetMaxWorkFactor(scryptWorkFactor)
	return identity, nil
}

func encryptionRecipient(req EncryptRequest) (age.Recipient, error) {
	switch req.Mode {
	case ModePassphrase:
		return passphraseRecipient(req.Passphrase)
	case ModeParano:
		if req.Passphrase == "" {
			return nil, errors.New("générez la phrase du coffre Parano")
		}
		fallthrough
	case ModeHybrid:
		return parseRecipient(req.Recipient)
	default:
		return nil, errors.New("mode de chiffrement inconnu")
	}
}

type ageIdentityFunc func([]*age.Stanza) ([]byte, error)

func (fn ageIdentityFunc) Unwrap(stanzas []*age.Stanza) ([]byte, error) {
	return fn(stanzas)
}

func ageMode(stanzas []*age.Stanza) (Mode, error) {
	if len(stanzas) == 1 && stanzas[0].Type == "scrypt" {
		return ModePassphrase, nil
	}
	if len(stanzas) == 0 {
		return "", errors.New("aucun destinataire age")
	}
	for _, stanza := range stanzas {
		if stanza.Type != "mlkem768x25519" {
			return "", errors.New("profil de destinataire age non pris en charge")
		}
	}
	return ModeHybrid, nil
}

func restrictIdentity(mode Mode, delegate age.Identity) age.Identity {
	return ageIdentityFunc(func(stanzas []*age.Stanza) ([]byte, error) {
		actual, err := ageMode(stanzas)
		if err != nil {
			return nil, err
		}
		if actual != mode {
			return nil, errors.New("le profil age du coffre ne correspond pas au mode attendu")
		}
		return delegate.Unwrap(stanzas)
	})
}

// GenerateIdentity creates an age-encrypted backup and verifies that it can
// be read before publishing it. The returned key is public.
func GenerateIdentity(ctx context.Context, destination, phrase string) (public string, err error) {
	recipient, err := passphraseRecipient(phrase)
	if err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	identity, err := age.GenerateHybridIdentity()
	if err != nil {
		return "", err
	}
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
	plaintext := []byte(identity.String() + "\n")
	defer clear(plaintext)
	encrypted, err := age.Encrypt(file, recipient)
	if err == nil {
		if _, err = encrypted.Write(plaintext); err == nil {
			err = encrypted.Close()
		}
		if err == nil {
			err = file.Sync()
		}
	}
	if err := errors.Join(err, file.Close()); err != nil {
		return "", err
	}

	backup, err := openRegular(staging.root, payloadName, nil)
	if err != nil {
		return "", err
	}
	restored, readErr := readIdentity(ctx, backup, phrase)
	if err := errors.Join(readErr, backup.Close()); err != nil {
		return "", err
	}
	public = identity.Recipient().String()
	if restored.Recipient().String() != public {
		return "", errors.New("la clé sauvegardée ne correspond pas à la clé générée")
	}
	if err := staging.publish(ctx); err != nil {
		return "", err
	}
	return public, nil
}

func loadIdentity(ctx context.Context, name, phrase string) (*age.HybridIdentity, error) {
	backup, err := openLocalFile(name)
	if err != nil {
		return nil, err
	}
	defer backup.Close()
	info, err := backup.Stat()
	if err != nil {
		return nil, err
	}
	if info.Size() > maxIdentityFile {
		return nil, errors.New("le fichier de sauvegarde de la clé est trop volumineux")
	}
	return readIdentity(ctx, backup, phrase)
}

func readIdentity(ctx context.Context, input io.Reader, phrase string) (*age.HybridIdentity, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	unlock, err := passphraseIdentity(phrase)
	if err != nil {
		return nil, errors.New("saisissez la phrase de la sauvegarde de clé")
	}
	encrypted := ctxReader{ctx: ctx, reader: io.LimitReader(input, maxIdentityFile+1)}
	plain, err := age.Decrypt(encrypted, restrictIdentity(ModePassphrase, unlock))
	if err != nil {
		return nil, fmt.Errorf("phrase de la sauvegarde incorrecte ou clé altérée : %w", err)
	}
	contents, err := io.ReadAll(io.LimitReader(plain, maxIdentityText+1))
	defer clear(contents)
	if err != nil {
		return nil, fmt.Errorf("la sauvegarde de clé est altérée : %w", err)
	}
	if len(contents) > maxIdentityText {
		return nil, errors.New("le contenu de la sauvegarde de clé est trop volumineux")
	}
	var identity *age.HybridIdentity
	for line := range strings.SplitSeq(string(contents), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if identity != nil {
			return nil, errors.New("la sauvegarde doit contenir une seule clé privée hybride")
		}
		identity, err = age.ParseHybridIdentity(line)
		if err != nil {
			return nil, errors.New("clé privée age hybride invalide")
		}
	}
	if identity == nil {
		return nil, errors.New("aucune clé privée hybride dans la sauvegarde")
	}
	return identity, nil
}
