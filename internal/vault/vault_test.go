package vault

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/mldsa"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"filippo.io/age"
)

func TestRoundTripMixedSelection(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	source := filepath.Join(dir, "Images")
	if err := os.MkdirAll(filepath.Join(source, "Vide"), 0o700); err != nil {
		t.Fatal(err)
	}
	large := bytes.Repeat([]byte{0, 5, 147, 255}, 260_000)
	image := filepath.Join(source, "été.bin")
	putFile(t, image, large)
	if runtime.GOOS != "windows" {
		if err := os.Chmod(image, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	note := filepath.Join(dir, "note.txt")
	putFile(t, note, []byte("KyberVault"))

	const archivePhrase = "parole de test destinée au coffre"
	const backupPhrase = "autre parole réservée à cette clé"
	backup := filepath.Join(dir, "Identite.age")
	recipient, err := GenerateIdentity(ctx, backup, backupPhrase)
	if err != nil {
		t.Fatal(err)
	}

	for _, mode := range []Mode{ModePassphrase, ModeHybrid, ModeParano, ModeUltraParano} {
		t.Run(string(mode), func(t *testing.T) {
			// A misleading extension must not influence mode recognition.
			archive := filepath.Join(dir, string(mode)+".bin")
			req := EncryptRequest{
				Sources: []string{image, source, note, note}, Destination: archive,
				Mode: mode, Passphrase: archivePhrase,
			}
			if mode != ModePassphrase {
				req.Recipient = recipient
			}
			if err := Encrypt(ctx, req, nil); err != nil {
				t.Fatal(err)
			}
			gotMode, err := Inspect(archive)
			if err != nil || mode != gotMode {
				t.Fatalf("inspect got %q with %v, want %q", gotMode, err, mode)
			}
			destination := filepath.Join(dir, "restored-"+string(mode))
			restore := DecryptRequest{
				Archive: archive, Destination: destination, Passphrase: archivePhrase,
				IdentityFile: backup, IdentityPassphrase: backupPhrase,
			}
			if err := Decrypt(ctx, restore, nil); err != nil {
				t.Fatal(err)
			}
			checkContents(t, filepath.Join(destination, "Images", "été.bin"), large)
			if runtime.GOOS != "windows" {
				info, err := os.Stat(filepath.Join(destination, "Images", "été.bin"))
				if err != nil || info.Mode().Perm() != 0o700 {
					t.Fatalf("executable binary permission was not restored: %v, %v", info, err)
				}
			}
			checkContents(t, filepath.Join(destination, "note.txt"), []byte("KyberVault"))
			if info, err := os.Stat(filepath.Join(destination, "Images", "Vide")); err != nil || !info.IsDir() {
				t.Fatalf("empty folder was not restored: %v", err)
			}
			checkAbsent(t, filepath.Join(destination, "été.bin"))
			checkContents(t, image, large)

			if mode == ModeParano || mode == ModeUltraParano {
				restore.Destination = filepath.Join(dir, "missing-key")
				restore.IdentityFile = ""
				if err := Decrypt(ctx, restore, nil); err == nil {
					t.Fatal("Parano accepted only its phrase")
				}
				checkAbsent(t, restore.Destination)
				restore.Destination = filepath.Join(dir, "missing-phrase")
				restore.IdentityFile = backup
				restore.Passphrase = ""
				if err := Decrypt(ctx, restore, nil); err == nil {
					t.Fatal("Parano accepted only its key")
				}
				checkAbsent(t, restore.Destination)
				restore.Destination = filepath.Join(dir, "incorrect-phrase")
				restore.Passphrase = "wrong"
				if err := Decrypt(ctx, restore, nil); err == nil {
					t.Fatal("Parano accepted an incorrect phrase")
				}
				checkAbsent(t, restore.Destination)
			}
		})
	}
}

func TestPassphraseRecipientsRejectMixedKeyConfiguration(t *testing.T) {
	for _, req := range []EncryptRequest{
		{Mode: ModePassphrase, Passphrase: "test phrase", Recipient: "unexpected key"},
		{Mode: ModeParano, Passphrase: "test phrase", Recipients: []string{"recovery without primary"}},
		{Mode: ModeUltraParano, Passphrase: "test phrase", Recipients: []string{"recovery without primary"}},
	} {
		if _, err := encryptionRecipients(req); err == nil {
			t.Fatalf("%s accepted an ambiguous passphrase and key configuration", req.Mode)
		}
	}
}

func TestRestoreRejectsUnsafeEntriesAndCorruption(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	for name, entries := range map[string][]tar.Header{
		"traversal": {{Name: "../outside", Typeflag: tar.TypeReg}},
		"symlink":   {{Name: "alias", Typeflag: tar.TypeSymlink, Linkname: "file"}},
		"collision": {{Name: "Photo", Typeflag: tar.TypeReg}, {Name: "photo", Typeflag: tar.TypeReg}},
		"parent":    {{Name: "Docs/1", Typeflag: tar.TypeReg}, {Name: "docs/2", Typeflag: tar.TypeReg}},
	} {
		t.Run(name, func(t *testing.T) {
			archive, backup := ageFixture(t, dir, name, entries, false)
			restore := DecryptRequest{Archive: archive, Destination: filepath.Join(dir, name), IdentityFile: backup, IdentityPassphrase: testKeyPhrase}
			if err := Decrypt(ctx, restore, nil); err == nil {
				t.Fatal("invalid archive was restored")
			}
			checkAbsent(t, restore.Destination)
			checkAbsent(t, filepath.Join(dir, "outside"))
			checkNoStage(t, dir)
		})
	}
	t.Run("corrupt tag", func(t *testing.T) {
		archive, backup := ageFixture(t, dir, "tag", []tar.Header{{Name: "data", Typeflag: tar.TypeReg}}, true)
		restore := DecryptRequest{Archive: archive, Destination: filepath.Join(dir, "tag"), IdentityFile: backup, IdentityPassphrase: testKeyPhrase}
		if err := Decrypt(ctx, restore, nil); err == nil {
			t.Fatal("archive with an altered tag was restored")
		}
		checkAbsent(t, restore.Destination)
		checkNoStage(t, dir)
	})
}

func TestCorruptOrTruncatedVaultNeverPublishesFiles(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	source := filepath.Join(dir, "source.txt")
	putFile(t, source, []byte("confidential test data"))
	backup := filepath.Join(dir, "private-key.age")
	const keyPhrase = "independent private key backup phrase"
	const vaultPhrase = "independent vault passphrase"
	recipient, err := GenerateIdentity(ctx, backup, keyPhrase)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []Mode{ModePassphrase, ModeHybrid, ModeParano, ModeUltraParano} {
		t.Run(string(mode), func(t *testing.T) {
			archive := filepath.Join(dir, string(mode)+".tar.age")
			req := EncryptRequest{
				Sources: []string{source}, Destination: archive, Mode: mode,
				Passphrase: vaultPhrase,
			}
			if mode != ModePassphrase {
				req.Recipient = recipient
			}
			if err := Encrypt(ctx, req, nil); err != nil {
				t.Fatal(err)
			}
			original, err := os.ReadFile(archive)
			if err != nil {
				t.Fatal(err)
			}
			for _, mutation := range []struct {
				name string
				data []byte
			}{
				{name: "corrupt final byte", data: func() []byte {
					data := bytes.Clone(original)
					data[len(data)-1] ^= 0x80
					return data
				}()},
				{name: "truncate final byte", data: original[:len(original)-1]},
			} {
				t.Run(mutation.name, func(t *testing.T) {
					bad := filepath.Join(dir, string(mode)+"-"+strings.ReplaceAll(mutation.name, " ", "-")+".age")
					putFile(t, bad, mutation.data)
					output := bad + "-restored"
					err := Decrypt(ctx, DecryptRequest{
						Archive: bad, Destination: output, Passphrase: vaultPhrase,
						IdentityFile: backup, IdentityPassphrase: keyPhrase,
					}, nil)
					if err == nil {
						t.Fatal("tampered vault was accepted")
					}
					checkAbsent(t, output)
					checkNoStage(t, dir)
				})
			}
		})
	}
	checkContents(t, source, []byte("confidential test data"))
}

func TestRecoveryRecipientAndPadding(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	source := filepath.Join(dir, "small.txt")
	putFile(t, source, []byte("a small private document"))
	primaryBackup := filepath.Join(dir, "primary.key.age")
	recoveryBackup := filepath.Join(dir, "recovery.key.age")
	primary, err := GenerateIdentity(ctx, primaryBackup, "primary backup phrase")
	if err != nil {
		t.Fatal(err)
	}
	recovery, err := GenerateIdentity(ctx, recoveryBackup, "recovery backup phrase")
	if err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(dir, "padded.tar.age")
	request := EncryptRequest{
		Sources: []string{source}, Destination: archive, Mode: ModeHybrid,
		Recipient: primary, Recipients: []string{recovery}, PadSize: true,
	}
	if err := Encrypt(ctx, request, nil); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(archive)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() < 64<<10 {
		t.Fatalf("padding had no observable effect: %d bytes", info.Size())
	}
	for _, key := range []struct{ file, phrase, name string }{
		{primaryBackup, "primary backup phrase", "primary"},
		{recoveryBackup, "recovery backup phrase", "recovery"},
	} {
		destination := filepath.Join(dir, key.name)
		if err := Decrypt(ctx, DecryptRequest{
			Archive: archive, Destination: destination,
			IdentityFile: key.file, IdentityPassphrase: key.phrase,
		}, nil); err != nil {
			t.Fatal(err)
		}
		checkContents(t, filepath.Join(destination, "small.txt"), []byte("a small private document"))
	}
	request.Destination = filepath.Join(dir, "duplicate.tar.age")
	request.Recipients = []string{primary}
	if err := Encrypt(ctx, request, nil); err == nil {
		t.Fatal("accepted the same post-quantum recipient twice")
	}
	checkAbsent(t, request.Destination)
}

func TestSignedVaultRequiresTrustedSigner(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	source := filepath.Join(dir, "document.txt")
	putFile(t, source, []byte("signed contents"))
	archive := filepath.Join(dir, "document.tar.age")
	if err := Encrypt(ctx, EncryptRequest{
		Sources: []string{source}, Destination: archive,
		Mode: ModePassphrase, Passphrase: "vault phrase",
	}, nil); err != nil {
		t.Fatal(err)
	}
	keyBackup := filepath.Join(dir, "signing.key.age")
	public, err := GenerateSigningKey(ctx, keyBackup, "independent signing key phrase")
	if err != nil {
		t.Fatal(err)
	}
	if err := SignArchive(ctx, archive, keyBackup, "independent signing key phrase"); err != nil {
		t.Fatal(err)
	}
	valid := DecryptRequest{
		Archive: archive, Destination: filepath.Join(dir, "valid"),
		Passphrase: "vault phrase", SignaturePublicKey: public,
	}
	if err := Decrypt(ctx, valid, nil); err != nil {
		t.Fatal(err)
	}
	checkContents(t, filepath.Join(valid.Destination, "document.txt"), []byte("signed contents"))
	wrongKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	for _, testcase := range []struct{ name, key string }{
		{"no trusted key", ""},
		{"wrong trusted key", signingPublic(wrongKey.PublicKey())},
	} {
		req := valid
		req.Destination = filepath.Join(dir, testcase.name)
		req.SignaturePublicKey = testcase.key
		if err := Decrypt(ctx, req, nil); err == nil {
			t.Fatalf("accepted %s", testcase.name)
		}
		checkAbsent(t, req.Destination)
	}
	sidecar := archive + ".sig"
	original, err := os.ReadFile(sidecar)
	if err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Clone(original)
	tampered[len(tampered)-20] ^= 1
	putFile(t, sidecar, tampered)
	bad := valid
	bad.Destination = filepath.Join(dir, "bad signature")
	if err := Decrypt(ctx, bad, nil); err == nil {
		t.Fatal("accepted an altered signature")
	}
	checkAbsent(t, bad.Destination)
	if err := os.Remove(archive + ".sig"); err != nil {
		t.Fatal(err)
	}
	missing := valid
	missing.Destination = filepath.Join(dir, "missing signature")
	if err := Decrypt(ctx, missing, nil); err == nil {
		t.Fatal("accepted a missing required signature")
	}
	checkAbsent(t, missing.Destination)
	checkNoStage(t, dir)
}

const testKeyPhrase = "test only key backup phrase"

func ageFixture(t *testing.T, dir, name string, entries []tar.Header, corrupt bool) (archive, backup string) {
	t.Helper()
	identity, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	// Lower work factor only for these test fixtures.
	recipient, err := age.NewScryptRecipient(testKeyPhrase)
	if err != nil {
		t.Fatal(err)
	}
	recipient.SetWorkFactor(10)
	var identityData bytes.Buffer
	writer, err := age.Encrypt(&identityData, recipient)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write([]byte(identity.String() + "\n")); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	backup = filepath.Join(dir, name+"-key.age")
	putFile(t, backup, identityData.Bytes())

	var data bytes.Buffer
	writer, err = age.Encrypt(&data, identity.Recipient())
	if err != nil {
		t.Fatal(err)
	}
	tarWriter := tar.NewWriter(writer)
	for _, header := range entries {
		if err := tarWriter.WriteHeader(&header); err != nil {
			t.Fatal(err)
		}
	}
	if err := tarWriter.Close(); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if corrupt {
		data.Bytes()[data.Len()-1] ^= 0x80
	}
	archive = filepath.Join(dir, name+".tar.age")
	putFile(t, archive, data.Bytes())
	return archive, backup
}

func TestPublicationIsExclusiveAndCancellationLeavesNoOutput(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "fichier")
	putFile(t, file, []byte("source"))
	identity, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(dir, "coffre.tar.age")
	request := EncryptRequest{Sources: []string{file}, Destination: destination, Mode: ModeHybrid, Recipient: identity.Recipient().String()}

	ctx, cancel := context.WithCancel(context.Background())
	err = Encrypt(ctx, request, func(progress Progress) {
		if progress.Phase == "verify" {
			cancel()
		}
	})
	cancel()
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("want cancellation, got %v", err)
	}
	checkAbsent(t, destination)
	checkNoStage(t, dir)

	err = Encrypt(context.Background(), request, func(progress Progress) {
		if progress.Phase == "verify" {
			putFile(t, destination, []byte("unrelated"))
		}
	})
	if !errors.Is(err, fs.ErrExist) {
		t.Fatalf("want destination collision, got %v", err)
	}
	checkContents(t, destination, []byte("unrelated"))
	checkNoStage(t, dir)
}

func TestPassphraseWordlist(t *testing.T) {
	seen := make(map[string]bool)
	for index := 1; index < len(wordEntries); index += 2 {
		seen[wordEntries[index]] = true
	}
	if len(seen) != wordCount {
		t.Fatalf("word list has %d distinct items, want %d", len(seen), wordCount)
	}
	phrase, err := GeneratePassphrase()
	if err != nil || len(strings.Fields(phrase)) != passphraseWords {
		t.Fatalf("invalid passphrase: %v", err)
	}
	for _, word := range strings.Fields(phrase) {
		if !seen[word] {
			t.Fatal("word outside dictionary")
		}
	}
}

func TestArchivePathBounds(t *testing.T) {
	if _, err := archivePath(strings.Repeat("normal/", 40)+"file.txt", false); err != nil {
		t.Fatalf("ordinary nested path rejected: %v", err)
	}
	for _, name := range []string{strings.Repeat("a/", 256) + "file", strings.Repeat(strings.Repeat("a", 240)+"/", 18) + "file"} {
		if _, err := archivePath(name, false); err == nil {
			t.Fatal("oversized archive path accepted")
		}
	}
}

func FuzzArchivePaths(f *testing.F) {
	for _, name := range []string{"photos/été.png", "../data", "config/NUL.txt", "foo\\bar", "/absolute", "folder/"} {
		f.Add(name, true)
	}
	f.Fuzz(func(t *testing.T, name string, isDir bool) {
		if len(name) > 4096 {
			t.Skip()
		}
		clean, err := archivePath(name, isDir)
		if err == nil && (!fs.ValidPath(clean) || clean == "." || strings.ContainsAny(clean, "\\:")) {
			t.Fatal("accepted a non-portable path")
		}
	})
}

func putFile(t *testing.T, name string, data []byte) {
	t.Helper()
	if err := os.WriteFile(name, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func checkContents(t *testing.T, name string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(name)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("unexpected contents at %q: length %d, error %v", name, len(got), err)
	}
}

func checkAbsent(t *testing.T, name string) {
	t.Helper()
	if _, err := os.Lstat(name); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("expected %q to be absent, got %v", name, err)
	}
}

func checkNoStage(t *testing.T, dir string) {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(dir, ".kybervault-*"))
	if err != nil || len(matches) != 0 {
		t.Fatalf("unexpected temporary entries %v, error %v", matches, err)
	}
}
