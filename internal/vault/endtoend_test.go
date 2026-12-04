package vault

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
)

// TestEndToEndArchiveMatrix exercises the public vault operations with the
// same mixed selection in every supported encryption mode. It checks the
// complete restored tree, including zero-length and executable binary files.
func TestEndToEndArchiveMatrix(t *testing.T) {
	root := t.TempDir()
	project := filepath.Join(root, "Projet été")
	if err := os.MkdirAll(filepath.Join(project, "docs", "empty folder"), 0o700); err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		"Projet été/docs/notes.txt": []byte("été, résumé\n"),
		"Projet été/empty.bin":      {},
		"Projet été/payload.bin":    bytes.Repeat([]byte{0, 1, 2, 255}, 16_389),
		"startup.exe":               {0x4d, 0x5a, 0, 255},
	}
	for name, data := range files {
		putFile(t, filepath.Join(root, filepath.FromSlash(name)), data)
	}
	program := filepath.Join(root, "startup.exe")
	if runtime.GOOS != "windows" {
		if err := os.Chmod(program, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	backup := filepath.Join(root, "private.key.age")
	const keyPhrase = "end-to-end private key backup phrase"
	const vaultPhrase = "end-to-end vault passphrase"
	recipient, err := GenerateIdentity(t.Context(), backup, keyPhrase)
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []struct {
		name      string
		mode      Mode
		keyAccess bool
	}{
		{"passphrase", ModePassphrase, false},
		{"post-quantum-key", ModeHybrid, true},
		{"passphrase-parano", ModeParano, false},
		{"key-parano", ModeParano, true},
		{"passphrase-ultra", ModeUltraParano, false},
		{"key-ultra", ModeUltraParano, true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			archive := filepath.Join(root, "matrix-"+scenario.name+".vault")
			request := EncryptRequest{
				Sources: []string{project, program}, Destination: archive,
				Mode: scenario.mode, Passphrase: vaultPhrase, PadSize: true,
			}
			if scenario.keyAccess {
				request.Recipient = recipient
			}
			if err := Encrypt(t.Context(), request, nil); err != nil {
				t.Fatal(err)
			}
			if inspected, err := Inspect(archive); err != nil || inspected != scenario.mode {
				t.Fatalf("inspect = %q, %v; want %q", inspected, err, scenario.mode)
			}
			destination := filepath.Join(root, "restored-"+scenario.name)
			restore := DecryptRequest{Archive: archive, Destination: destination, Passphrase: vaultPhrase}
			if scenario.keyAccess {
				restore.IdentityFile, restore.IdentityPassphrase = backup, keyPhrase
			}
			if err := Decrypt(t.Context(), restore, nil); err != nil {
				t.Fatal(err)
			}
			assertRestoredTree(t, destination, files, []string{
				"Projet été", "Projet été/docs", "Projet été/docs/empty folder",
			})
			checkNoStage(t, root)
		})
	}
}

func TestPassphraseCascadesRoundTripWithoutPrivateKey(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "binary.exe")
	contents := []byte{0, 1, 2, 255, 0, 127}
	putFile(t, source, contents)
	const phrase = "independent passphrase for a cascaded vault"
	for _, mode := range []Mode{ModeParano, ModeUltraParano} {
		t.Run(string(mode), func(t *testing.T) {
			archive := filepath.Join(root, "phrase-"+string(mode)+".vault")
			if err := Encrypt(t.Context(), EncryptRequest{
				Sources: []string{source}, Destination: archive, Mode: mode,
				Passphrase: phrase, PadSize: true,
			}, nil); err != nil {
				t.Fatal(err)
			}
			if got, err := Inspect(archive); err != nil || got != mode {
				t.Fatalf("inspect = %q, %v; want %q", got, err, mode)
			}
			for name, mutate := range map[string]func(*DecryptRequest){
				"wrong phrase": func(req *DecryptRequest) { req.Passphrase = "incorrect phrase" },
				"key selected": func(req *DecryptRequest) { req.IdentityFile = filepath.Join(root, "unused.key.age") },
			} {
				t.Run(name, func(t *testing.T) {
					req := DecryptRequest{
						Archive: archive, Destination: filepath.Join(root, string(mode)+"-"+name),
						Passphrase: phrase,
					}
					mutate(&req)
					if err := Decrypt(t.Context(), req, nil); err == nil {
						t.Fatal("an incorrect credential combination opened the vault")
					}
					checkAbsent(t, req.Destination)
					checkNoStage(t, root)
				})
			}
			destination := filepath.Join(root, "restored-phrase-"+string(mode))
			if err := Decrypt(t.Context(), DecryptRequest{
				Archive: archive, Destination: destination, Passphrase: phrase,
			}, nil); err != nil {
				t.Fatal(err)
			}
			checkContents(t, filepath.Join(destination, "binary.exe"), contents)
			checkNoStage(t, root)
		})
	}
}

func assertRestoredTree(t *testing.T, destination string, files map[string][]byte, directories []string) {
	t.Helper()
	var got []string
	err := filepath.WalkDir(destination, func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if name == destination {
			return nil
		}
		relative, err := filepath.Rel(destination, name)
		if err != nil {
			return err
		}
		relative = filepath.ToSlash(relative)
		got = append(got, relative)
		if entry.IsDir() {
			if !slices.Contains(directories, relative) {
				t.Errorf("unexpected directory %q", relative)
			}
			return nil
		}
		want, ok := files[relative]
		if !ok {
			t.Errorf("unexpected file %q", relative)
			return nil
		}
		data, err := os.ReadFile(name)
		if err != nil || !bytes.Equal(data, want) {
			t.Errorf("file %q did not round-trip: %v", relative, err)
		}
		if relative == "startup.exe" && runtime.GOOS != "windows" {
			info, err := entry.Info()
			if err != nil || info.Mode().Perm() != 0o700 {
				t.Errorf("executable mode = %v, %v; want 0700", info, err)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	for name := range files {
		want = append(want, name)
	}
	want = append(want, directories...)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("restored paths = %q; want %q", got, want)
	}
}

func TestEndToEndRejectsWrongCredentials(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "secret.bin")
	putFile(t, source, []byte{0, 1, 255})
	const vaultPhrase = "correct independent vault phrase"
	const keyPhrase = "correct independent backup phrase"
	backup := filepath.Join(root, "correct.key.age")
	recipient, err := GenerateIdentity(t.Context(), backup, keyPhrase)
	if err != nil {
		t.Fatal(err)
	}
	otherBackup := filepath.Join(root, "other.key.age")
	if _, err := GenerateIdentity(t.Context(), otherBackup, "other independent backup phrase"); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []Mode{ModePassphrase, ModeHybrid, ModeParano, ModeUltraParano} {
		t.Run(string(mode), func(t *testing.T) {
			archive := filepath.Join(root, string(mode)+".vault")
			encrypt := EncryptRequest{
				Sources: []string{source}, Destination: archive, Mode: mode,
				Passphrase: vaultPhrase,
			}
			if mode != ModePassphrase {
				encrypt.Recipient = recipient
			}
			if err := Encrypt(t.Context(), encrypt, nil); err != nil {
				t.Fatal(err)
			}
			base := DecryptRequest{
				Archive: archive, Passphrase: vaultPhrase,
				IdentityFile: backup, IdentityPassphrase: keyPhrase,
			}
			cases := map[string]func(*DecryptRequest){
				"wrong vault phrase": func(req *DecryptRequest) { req.Passphrase = "wrong vault phrase" },
			}
			if mode == ModeHybrid {
				delete(cases, "wrong vault phrase") // Hybrid vaults do not use a vault phrase.
			}
			if mode != ModePassphrase {
				cases["wrong backup phrase"] = func(req *DecryptRequest) { req.IdentityPassphrase = "wrong backup phrase" }
				cases["wrong private key"] = func(req *DecryptRequest) {
					req.IdentityFile = otherBackup
					req.IdentityPassphrase = "other independent backup phrase"
				}
			}
			for name, mutate := range cases {
				t.Run(name, func(t *testing.T) {
					req := base
					req.Destination = filepath.Join(root, string(mode)+"-"+name)
					mutate(&req)
					if err := Decrypt(t.Context(), req, nil); err == nil {
						t.Fatal("wrong credential opened a vault")
					}
					checkAbsent(t, req.Destination)
					checkNoStage(t, root)
				})
			}
			base.Destination = filepath.Join(root, string(mode)+"-valid")
			if err := Decrypt(t.Context(), base, nil); err != nil {
				t.Fatalf("valid credentials failed after rejected attempts: %v", err)
			}
			checkContents(t, filepath.Join(base.Destination, "secret.bin"), []byte{0, 1, 255})
		})
	}
}

func TestUltraParanoRejectsTamperAtomically(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "secret.bin")
	putFile(t, source, bytes.Repeat([]byte{0, 1, 255}, 20000))
	backup := filepath.Join(root, "private.key.age")
	recipient, err := GenerateIdentity(t.Context(), backup, "independent private key phrase")
	if err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(root, "ultra.tar.age.pgp.ascon")
	if err := Encrypt(t.Context(), EncryptRequest{
		Sources: []string{source}, Destination: archive, Mode: ModeUltraParano,
		Recipient: recipient, Passphrase: "independent vault phrase",
	}, nil); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	data[len(data)-1] ^= 1 // The final Ascon authentication tag must be checked.
	damaged := filepath.Join(root, "damaged.tar.age.pgp.ascon")
	putFile(t, damaged, data)
	destination := filepath.Join(root, "restored")
	if err := Decrypt(t.Context(), DecryptRequest{
		Archive: damaged, Destination: destination, Passphrase: "independent vault phrase",
		IdentityFile: backup, IdentityPassphrase: "independent private key phrase",
	}, nil); err == nil {
		t.Fatal("tampered Ultra Parano vault was restored")
	}
	checkAbsent(t, destination)
	checkNoStage(t, root)
}

func TestEndToEndDecryptIsAtomic(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "source.bin")
	putFile(t, source, bytes.Repeat([]byte{0, 255}, 80_000))
	backup := filepath.Join(root, "private.key.age")
	const keyPhrase = "independent private key phrase"
	recipient, err := GenerateIdentity(t.Context(), backup, keyPhrase)
	if err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(root, "atomic.tar.age")
	if err := Encrypt(t.Context(), EncryptRequest{
		Sources: []string{source}, Destination: archive, Mode: ModeHybrid, Recipient: recipient,
	}, nil); err != nil {
		t.Fatal(err)
	}
	base := DecryptRequest{Archive: archive, IdentityFile: backup, IdentityPassphrase: keyPhrase}
	ctx, cancel := context.WithCancel(t.Context())
	cancelled := base
	cancelled.Destination = filepath.Join(root, "cancelled")
	err = Decrypt(ctx, cancelled, func(progress Progress) {
		if progress.Phase == "verify" {
			cancel()
		}
	})
	cancel()
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("decrypt cancellation = %v; want context.Canceled", err)
	}
	checkAbsent(t, cancelled.Destination)
	checkNoStage(t, root)

	occupied := filepath.Join(root, "occupied")
	putFile(t, occupied, []byte("existing data"))
	collision := base
	collision.Destination = occupied
	if err := Decrypt(t.Context(), collision, nil); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("decrypt destination collision = %v; want fs.ErrExist", err)
	}
	checkContents(t, occupied, []byte("existing data"))
	checkNoStage(t, root)

	original, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	for _, mutation := range []struct {
		name string
		data []byte
	}{
		{name: "middle byte", data: func() []byte {
			changed := bytes.Clone(original)
			changed[len(changed)/2] ^= 0x40
			return changed
		}()},
		{name: "trailing byte", data: append(bytes.Clone(original), 0x7f)},
	} {
		t.Run(mutation.name, func(t *testing.T) {
			bad := filepath.Join(root, mutation.name+".tar.age")
			putFile(t, bad, mutation.data)
			req := base
			req.Archive = bad
			req.Destination = filepath.Join(root, mutation.name+"-output")
			if err := Decrypt(t.Context(), req, nil); err == nil {
				t.Fatal("altered vault was accepted")
			}
			checkAbsent(t, req.Destination)
			checkNoStage(t, root)
		})
	}
}

func TestEndToEndSignedParanoRecovery(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "shared.txt")
	putFile(t, source, []byte("shared secret"))
	primaryBackup := filepath.Join(root, "primary.key.age")
	recoveryBackup := filepath.Join(root, "recovery.key.age")
	primary, err := GenerateIdentity(t.Context(), primaryBackup, "primary backup phrase")
	if err != nil {
		t.Fatal(err)
	}
	recovery, err := GenerateIdentity(t.Context(), recoveryBackup, "recovery backup phrase")
	if err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(root, "signed-parano.tar.age.pgp")
	if err := Encrypt(t.Context(), EncryptRequest{
		Sources: []string{source}, Destination: archive, Mode: ModeParano,
		Passphrase: "independent vault phrase", Recipient: primary,
		Recipients: []string{recovery}, PadSize: true,
	}, nil); err != nil {
		t.Fatal(err)
	}
	signerBackup := filepath.Join(root, "signer.key.age")
	public, err := GenerateSigningKey(t.Context(), signerBackup, "signer backup phrase")
	if err != nil {
		t.Fatal(err)
	}
	if err := SignArchive(t.Context(), archive, signerBackup, "signer backup phrase"); err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(root, "signed-parano-restored")
	if err := Decrypt(t.Context(), DecryptRequest{
		Archive: archive, Destination: destination,
		Passphrase: "independent vault phrase", IdentityFile: recoveryBackup,
		IdentityPassphrase: "recovery backup phrase", SignaturePublicKey: public,
	}, nil); err != nil {
		t.Fatal(err)
	}
	checkContents(t, filepath.Join(destination, "shared.txt"), []byte("shared secret"))
	checkNoStage(t, root)
}
