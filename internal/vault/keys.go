package vault

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"strings"

	"filippo.io/age"
	"github.com/crdffrance/KyberVault/internal/l10n"
	"github.com/crdffrance/KyberVault/internal/memoryguard"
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
	return GeneratePassphraseWords(passphraseWords)
}

// GeneratePassphraseWords permits a longer generated phrase without changing
// the on-disk vault format or accepting an insecurely short generated phrase.
func GeneratePassphraseWords(count int) (string, error) {
	if count < 8 || count > 24 {
		return "", l10n.NewError("choisissez entre 8 et 24 mots", "choose between 8 and 24 words")
	}
	if len(wordEntries) != wordCount*2 {
		return "", l10n.NewError("liste de mots interne invalide", "invalid built-in word list")
	}
	limit := big.NewInt(wordCount)
	words := make([]string, count)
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
		return nil, l10n.NewError("clé publique age hybride invalide", "invalid hybrid age public key")
	}
	return recipient, nil
}

func passphraseRecipient(phrase string) (*age.ScryptRecipient, error) {
	if phrase == "" {
		return nil, l10n.NewError("saisissez une phrase secrète", "enter a passphrase")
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
		return nil, l10n.NewError("saisissez une phrase secrète", "enter a passphrase")
	}
	identity, err := age.NewScryptIdentity(phrase)
	if err != nil {
		return nil, err
	}
	identity.SetMaxWorkFactor(scryptWorkFactor)
	return identity, nil
}

func encryptionRecipients(req EncryptRequest) ([]age.Recipient, error) {
	switch req.Mode {
	case ModePassphrase:
		if req.Recipient != "" || len(req.Recipients) != 0 {
			return nil, l10n.NewError("le mode phrase ne peut pas ajouter de clé publique", "passphrase mode cannot add a public key")
		}
		recipient, err := passphraseRecipient(req.Passphrase)
		if err != nil {
			return nil, err
		}
		return []age.Recipient{recipient}, nil
	case ModeParano, ModeUltraParano:
		if req.Passphrase == "" {
			return nil, l10n.NewError("générez la phrase du coffre Parano", "generate the Parano vault passphrase")
		}
		if req.Recipient == "" {
			if len(req.Recipients) != 0 {
				return nil, l10n.NewError("une clé de secours exige une clé principale", "a recovery key requires a primary key")
			}
			recipient, err := passphraseRecipient(req.Passphrase)
			if err != nil {
				return nil, err
			}
			return []age.Recipient{recipient}, nil
		}
		fallthrough
	case ModeHybrid:
		values := append([]string{req.Recipient}, req.Recipients...)
		if len(values) > 8 {
			return nil, l10n.NewError("trop de destinataires", "too many recipients")
		}
		recipients := make([]age.Recipient, 0, len(values))
		seen := make(map[string]bool, len(values))
		for _, value := range values {
			key, err := parseRecipient(value)
			if err != nil {
				return nil, err
			}
			if seen[key.String()] {
				return nil, l10n.NewError("clé publique ajoutée deux fois", "duplicate public key")
			}
			seen[key.String()] = true
			recipients = append(recipients, key)
		}
		return recipients, nil
	default:
		return nil, l10n.NewError("mode de chiffrement inconnu", "unknown encryption mode")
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
		return "", l10n.NewError("aucun destinataire age", "no age recipient")
	}
	for _, stanza := range stanzas {
		if stanza.Type != "mlkem768x25519" {
			return "", l10n.NewError("profil de destinataire age non pris en charge", "unsupported age recipient profile")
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
			return nil, l10n.NewError("le profil age du coffre ne correspond pas au mode attendu", "the vault’s age profile does not match the expected mode")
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
	plaintextLocked := memoryguard.Lock(plaintext)
	defer memoryguard.Clear(plaintext, plaintextLocked)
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
		return "", l10n.NewError("la clé sauvegardée ne correspond pas à la clé générée", "the backed-up key does not match the generated key")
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
		return nil, l10n.NewError("le fichier de sauvegarde de la clé est trop volumineux", "the key backup file is too large")
	}
	return readIdentity(ctx, backup, phrase)
}

func readIdentity(ctx context.Context, input io.Reader, phrase string) (*age.HybridIdentity, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	unlock, err := passphraseIdentity(phrase)
	if err != nil {
		return nil, l10n.NewError("saisissez la phrase de la sauvegarde de clé", "enter the key backup passphrase")
	}
	encrypted := ctxReader{ctx: ctx, reader: io.LimitReader(input, maxIdentityFile+1)}
	plain, err := age.Decrypt(encrypted, restrictIdentity(ModePassphrase, unlock))
	if err != nil {
		return nil, l10n.Errorf("phrase de la sauvegarde incorrecte ou clé altérée : %w", "incorrect backup passphrase or damaged key: %w", err)
	}
	contents, err := io.ReadAll(io.LimitReader(plain, maxIdentityText+1))
	contentsLocked := memoryguard.Lock(contents)
	defer memoryguard.Clear(contents, contentsLocked)
	if err != nil {
		return nil, l10n.Errorf("la sauvegarde de clé est altérée : %w", "the key backup is damaged: %w", err)
	}
	if len(contents) > maxIdentityText {
		return nil, l10n.NewError("le contenu de la sauvegarde de clé est trop volumineux", "the key backup contents are too large")
	}
	var identity *age.HybridIdentity
	for line := range strings.SplitSeq(string(contents), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if identity != nil {
			return nil, l10n.NewError("la sauvegarde doit contenir une seule clé privée hybride", "the backup must contain exactly one hybrid private key")
		}
		identity, err = age.ParseHybridIdentity(line)
		if err != nil {
			return nil, l10n.NewError("clé privée age hybride invalide", "invalid hybrid age private key")
		}
	}
	if identity == nil {
		return nil, l10n.NewError("aucune clé privée hybride dans la sauvegarde", "the backup contains no hybrid private key")
	}
	return identity, nil
}
