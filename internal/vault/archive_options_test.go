package vault

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestRecoverySidecarStaysWithPinnedPartsDirectory(t *testing.T) {
	root := t.TempDir()
	original := filepath.Join(root, "vault.kvparts")
	if err := os.Mkdir(original, 0o700); err != nil {
		t.Fatal(err)
	}
	data := []byte("ciphertext fixture")
	digest := sha256.Sum256(data)
	index := partsIndex{Format: partsFormat, PartSize: minPartSize, Size: int64(len(data)), Parts: []partRecord{{Size: int64(len(data)), SHA256: hex.EncodeToString(digest[:])}}}
	manifest, err := json.Marshal(index)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(original, partsManifest), manifest, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(original, partName(0)), data, 0o600); err != nil {
		t.Fatal(err)
	}
	parity, err := os.Create(filepath.Join(original, recoveryFileName))
	if err != nil {
		t.Fatal(err)
	}
	if err := writeRecovery(t.Context(), bytes.NewReader(data), int64(len(data)), parity); err != nil {
		parity.Close()
		t.Fatal(err)
	}
	if err := parity.Close(); err != nil {
		t.Fatal(err)
	}
	raw, size, err := openParts(original, false)
	if err != nil {
		t.Fatal(err)
	}
	moved := filepath.Join(root, "moved.kvparts")
	if err := os.Rename(original, moved); err != nil {
		raw.Close()
		if runtime.GOOS == "windows" {
			t.Skipf("Windows keeps an open directory handle locked against renaming: %v", err)
		}
		t.Fatal(err)
	}
	if err := os.Mkdir(original, 0o700); err != nil {
		raw.Close()
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(original, recoveryFileName), []byte("wrong sidecar"), 0o600); err != nil {
		raw.Close()
		t.Fatal(err)
	}
	reader, _, err := openSplitWithRecovery(raw, size, true)
	if err != nil {
		t.Fatal(err)
	}
	got, readErr := io.ReadAll(reader)
	if err := errors.Join(readErr, reader.Close()); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("recovery read %q instead of pinned vault bytes", got)
	}
}

func TestCompressedArchiveModes(t *testing.T) {
	root := t.TempDir()
	input := filepath.Join(root, "large.txt")
	contents := bytes.Repeat([]byte("compressible text\n"), 4096)
	putFile(t, input, contents)
	backup := filepath.Join(root, "private.key.age")
	recipient, err := GenerateIdentity(t.Context(), backup, "private backup phrase")
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []struct {
		name string
		mode Mode
		key  bool
	}{
		{"phrase", ModePassphrase, false},
		{"hybrid", ModeHybrid, true},
		{"parano-phrase", ModeParano, false},
		{"parano-key", ModeParano, true},
		{"ultra-phrase", ModeUltraParano, false},
		{"ultra-key", ModeUltraParano, true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			archive := filepath.Join(root, scenario.name+".vault")
			req := EncryptRequest{Sources: []string{input}, Destination: archive, Mode: scenario.mode, Passphrase: "compressed vault phrase", Compress: true, PadSize: true}
			if scenario.key {
				req.Recipient = recipient
			}
			if err := Encrypt(t.Context(), req, nil); err != nil {
				t.Fatal(err)
			}
			if got, err := Inspect(archive); err != nil || got != scenario.mode {
				t.Fatalf("Inspect = %s, %v", got, err)
			}
			dest := filepath.Join(root, "out-"+scenario.name)
			open := DecryptRequest{Archive: archive, Destination: dest, Passphrase: req.Passphrase}
			if scenario.key {
				open.IdentityFile, open.IdentityPassphrase = backup, "private backup phrase"
			}
			if err := Decrypt(t.Context(), open, nil); err != nil {
				t.Fatal(err)
			}
			checkContents(t, filepath.Join(dest, "large.txt"), contents)
		})
	}
}

func TestSplitRecoveryRepairsTwoShardsAndRejectsThree(t *testing.T) {
	root := t.TempDir()
	input := filepath.Join(root, "data.bin")
	contents := bytes.Repeat([]byte{0, 1, 2, 3, 255}, 520_000)
	putFile(t, input, contents)
	archive := filepath.Join(root, "data.tar.age.kvparts")
	if err := Encrypt(t.Context(), EncryptRequest{
		Sources: []string{input}, Destination: archive, Mode: ModePassphrase,
		Passphrase: "long recovery test phrase", SplitSize: minPartSize, Recovery: true,
	}, nil); err != nil {
		t.Fatal(err)
	}
	if got, err := Inspect(archive); err != nil || got != ModePassphrase {
		t.Fatalf("Inspect = %s, %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(archive, partName(2))); err != nil {
		t.Fatalf("expected multiple parts: %v", err)
	}
	for i, offset := range []int64{64 << 10, 128 << 10, 192 << 10} {
		part := filepath.Join(archive, partName(0))
		file, err := os.OpenFile(part, os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		var original [1]byte
		_, err = file.ReadAt(original[:], offset)
		if err == nil {
			original[0] ^= 0xff
			_, err = file.WriteAt(original[:], offset)
		}
		if closeErr := file.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			t.Fatal(err)
		}
		dest := filepath.Join(root, "repair-"+string(rune('1'+i)))
		err = Decrypt(t.Context(), DecryptRequest{Archive: archive, Destination: dest, Passphrase: "long recovery test phrase"}, nil)
		if i < 2 {
			if err != nil {
				t.Fatalf("%d damaged shards: %v", i+1, err)
			}
			checkContents(t, filepath.Join(dest, "data.bin"), contents)
		} else {
			if err == nil {
				t.Fatalf("three damaged shards: %v", err)
			}
			if _, statErr := os.Stat(dest); !os.IsNotExist(statErr) {
				t.Fatalf("failed restore published output: %v", statErr)
			}
		}
	}
	checkNoStage(t, root)
}

func TestSplitWithoutRecoveryAndSparseSize(t *testing.T) {
	root := t.TempDir()
	input := filepath.Join(root, "data.bin")
	contents := bytes.Repeat([]byte("abcd"), 600_000)
	putFile(t, input, contents)
	archive := filepath.Join(root, "plain.tar.age.kvparts")
	if err := Encrypt(t.Context(), EncryptRequest{Sources: []string{input}, Destination: archive, Mode: ModePassphrase, Passphrase: "split test phrase", SplitSize: minPartSize, Compress: true}, nil); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(root, "restored")
	if err := Decrypt(t.Context(), DecryptRequest{Archive: archive, Destination: dest, Passphrase: "split test phrase"}, nil); err != nil {
		t.Fatal(err)
	}
	checkContents(t, filepath.Join(dest, "data.bin"), contents)

	sparse := filepath.Join(root, "sparse.bin")
	file, err := os.Create(sparse)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Truncate(5 << 30); err != nil {
		t.Skipf("sparse files unsupported: %v", err)
	}
	file.Close()
	sources, err := selectedSources([]string{sparse})
	if err != nil {
		t.Fatal(err)
	}
	if got, _, err := sourceSize(t.Context(), sources); err != nil || got != 5<<30 {
		t.Fatalf("5 GiB source size = %d, %v", got, err)
	}
}

func TestSplitMissingPartAndRecoveryMetadataFailAtomically(t *testing.T) {
	for _, recovery := range []bool{false, true} {
		t.Run(map[bool]string{false: "missing-part", true: "damaged-recovery"}[recovery], func(t *testing.T) {
			root := t.TempDir()
			input := filepath.Join(root, "data.bin")
			putFile(t, input, bytes.Repeat([]byte{0, 1, 2, 3}, 500_000))
			archive := filepath.Join(root, "vault.tar.age.kvparts")
			if err := Encrypt(t.Context(), EncryptRequest{
				Sources: []string{input}, Destination: archive, Mode: ModePassphrase,
				Passphrase: "atomic failure phrase", SplitSize: minPartSize, Recovery: recovery,
			}, nil); err != nil {
				t.Fatal(err)
			}
			if recovery {
				parity := filepath.Join(archive, recoveryFileName)
				file, err := os.OpenFile(parity, os.O_RDWR, 0)
				if err != nil {
					t.Fatal(err)
				}
				_, err = file.WriteAt([]byte("invalid!"), 0)
				if closeErr := file.Close(); err == nil {
					err = closeErr
				}
				if err != nil {
					t.Fatal(err)
				}
			} else if err := os.Remove(filepath.Join(archive, partName(1))); err != nil {
				t.Fatal(err)
			}
			dest := filepath.Join(root, "restored")
			if err := Decrypt(t.Context(), DecryptRequest{Archive: archive, Destination: dest, Passphrase: "atomic failure phrase"}, nil); err == nil {
				t.Fatal("accepted incomplete split vault")
			}
			if _, err := os.Stat(dest); !os.IsNotExist(err) {
				t.Fatalf("failed restore published output: %v", err)
			}
			checkNoStage(t, root)
		})
	}
}

func TestConfigurablePassphraseLength(t *testing.T) {
	for _, length := range []int{8, 10, 12, 16, 24} {
		phrase, err := GeneratePassphraseWords(length)
		if err != nil || len(strings.Fields(phrase)) != length {
			t.Fatalf("%d words: %q, %v", length, phrase, err)
		}
	}
	for _, length := range []int{0, 7, 25} {
		if _, err := GeneratePassphraseWords(length); err == nil {
			t.Fatalf("accepted %d words", length)
		}
	}
}

func TestKeyfileIsRequiredWithPassphraseAcrossModes(t *testing.T) {
	root := t.TempDir()
	input := filepath.Join(root, "secret.txt")
	putFile(t, input, []byte("secret contents"))
	keyfile := filepath.Join(root, "factor.kvkey")
	if err := GenerateKeyFile(t.Context(), keyfile); err != nil {
		t.Fatal(err)
	}
	wrong := filepath.Join(root, "wrong.kvkey")
	if err := GenerateKeyFile(t.Context(), wrong); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []Mode{ModePassphrase, ModeParano, ModeUltraParano} {
		t.Run(string(mode), func(t *testing.T) {
			archive := filepath.Join(root, string(mode)+".tar.age")
			if err := Encrypt(t.Context(), EncryptRequest{
				Sources: []string{input}, Destination: archive, Mode: mode,
				Passphrase: "passphrase with second factor", KeyFile: keyfile,
			}, nil); err != nil {
				t.Fatal(err)
			}
			if got, err := Inspect(archive); err != nil || got != mode {
				t.Fatalf("Inspect = %s, %v", got, err)
			}
			if required, err := RequiresKeyFile(archive); err != nil || !required {
				t.Fatalf("RequiresKeyFile = %v, %v", required, err)
			}
			for _, caseName := range []string{"missing", "wrong keyfile", "wrong passphrase"} {
				req := DecryptRequest{Archive: archive, Destination: filepath.Join(root, string(mode)+"-"+caseName), Passphrase: "passphrase with second factor", KeyFile: keyfile}
				switch caseName {
				case "missing":
					req.KeyFile = ""
				case "wrong keyfile":
					req.KeyFile = wrong
				case "wrong passphrase":
					req.Passphrase = "incorrect phrase"
				}
				if err := Decrypt(t.Context(), req, nil); err == nil {
					t.Fatalf("accepted %s", caseName)
				}
				if _, err := os.Stat(req.Destination); !os.IsNotExist(err) {
					t.Fatalf("%s published output: %v", caseName, err)
				}
			}
			dest := filepath.Join(root, string(mode)+"-correct")
			if err := Decrypt(t.Context(), DecryptRequest{Archive: archive, Destination: dest, Passphrase: "passphrase with second factor", KeyFile: keyfile}, nil); err != nil {
				t.Fatal(err)
			}
			checkContents(t, filepath.Join(dest, "secret.txt"), []byte("secret contents"))
		})
	}
	if err := Encrypt(t.Context(), EncryptRequest{Sources: []string{input}, Destination: filepath.Join(root, "invalid"), Mode: ModeHybrid, Passphrase: "some phrase", KeyFile: keyfile}, nil); err == nil {
		t.Fatal("hybrid mode accepted a passphrase keyfile")
	}
}

func TestCombinedOptionsSignedSplitVault(t *testing.T) {
	root := t.TempDir()
	input := filepath.Join(root, "binary.bin")
	contents := bytes.Repeat([]byte{0, 1, 2, 255}, 200_000)
	putFile(t, input, contents)
	keyfile := filepath.Join(root, "factor.kvkey")
	if err := GenerateKeyFile(t.Context(), keyfile); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(root, "combined.tar.age.pgp.ascon.kvparts")
	if err := Encrypt(t.Context(), EncryptRequest{
		Sources: []string{input}, Destination: archive, Mode: ModeUltraParano,
		Passphrase: "combined options phrase", KeyFile: keyfile,
		Compress: true, PadSize: true, SplitSize: minPartSize, Recovery: true,
	}, nil); err != nil {
		t.Fatal(err)
	}
	signingKey := filepath.Join(root, "signing.key.age")
	public, err := GenerateSigningKey(t.Context(), signingKey, "signing key phrase")
	if err != nil {
		t.Fatal(err)
	}
	if err := SignArchive(t.Context(), archive, signingKey, "signing key phrase"); err != nil {
		t.Fatal(err)
	}
	part := filepath.Join(archive, partName(0))
	file, err := os.OpenFile(part, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	var value [1]byte
	_, err = file.ReadAt(value[:], 200)
	if err == nil {
		value[0] ^= 0xff
		_, err = file.WriteAt(value[:], 200)
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(root, "restored")
	if err := Decrypt(t.Context(), DecryptRequest{
		Archive: archive, Destination: dest, Passphrase: "combined options phrase",
		KeyFile: keyfile, SignaturePublicKey: public,
	}, nil); err != nil {
		t.Fatal(err)
	}
	checkContents(t, filepath.Join(dest, "binary.bin"), contents)
}
