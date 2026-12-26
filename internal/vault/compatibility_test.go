package vault

import (
	"os"
	"path/filepath"
	"testing"
)

// Each fixture was written by Encrypt from the Git tag in its filename, with
// that tag's module versions. Keep these bytes fixed across upgrades. The
// synthetic identities, keyfiles and passphrases are public test data only.
func TestReleasedVaultCompatibility(t *testing.T) {
	for _, sample := range []struct {
		name     string
		mode     Mode
		identity bool
		keyfile  bool
		signed   bool
	}{
		{name: "v0.1.1-alpha.1-phrase.tar.age", mode: ModePassphrase},
		{name: "v0.1.1-alpha.2-key-ultra.tar.age.pgp.ascon", mode: ModeUltraParano, identity: true},
		{name: "v0.1.1-alpha.3-phrase-parano.tar.age.pgp", mode: ModeParano},           // padded
		{name: "v0.1.1-alpha.4-phrase-ultra.tar.age.pgp.ascon", mode: ModeUltraParano}, // compressed
		{name: "v0.1.1-alpha.5-phrase.tar.age", mode: ModePassphrase, keyfile: true},
		{name: "v0.1.1-alpha.6-key-parano.tar.age.pgp", mode: ModeParano, identity: true},
		{name: "v0.1.1-beta.1-key.tar.age", mode: ModeHybrid, identity: true},
		{name: "v0.1.1-beta.2-phrase-parano.tar.age.pgp", mode: ModeParano},
		{name: "v0.1.1-phrase.tar.age", mode: ModePassphrase},
		{name: "v0.1.1-key.tar.age", mode: ModeHybrid, identity: true},
		{name: "v0.1.2-phrase-parano.tar.age.pgp", mode: ModeParano, keyfile: true},
		{name: "v0.1.2-key-parano.tar.age.pgp", mode: ModeParano, identity: true, signed: true},
		{name: "v0.1.3-phrase-ultra.kvparts", mode: ModeUltraParano},
		{name: "v0.1.3-key-ultra.tar.age.pgp.ascon", mode: ModeUltraParano, identity: true},
	} {
		t.Run(sample.name, func(t *testing.T) {
			root := t.TempDir()
			req := DecryptRequest{
				Archive:     filepath.Join("testdata", "compat", sample.name),
				Destination: filepath.Join(root, "restored"),
			}
			if got, err := Inspect(req.Archive); err != nil || got != sample.mode {
				t.Fatalf("Inspect = %q, %v, want %q", got, err, sample.mode)
			}
			if got, err := RequiresKeyFile(req.Archive); err != nil || got != sample.keyfile {
				t.Fatalf("RequiresKeyFile = %t, %v, want %t", got, err, sample.keyfile)
			}
			if sample.mode != ModeHybrid {
				req.Passphrase = "PUBLIC vault fixture only, do not use"
			}
			if sample.identity {
				req.IdentityFile = req.Archive + ".identity.age"
				req.IdentityPassphrase = "PUBLIC identity fixture only, do not use"
			}
			if sample.keyfile {
				req.KeyFile = req.Archive + ".kvkey"
			}
			if sample.signed {
				publicKey, err := os.ReadFile(req.Archive + ".pub")
				if err != nil {
					t.Fatal(err)
				}
				req.SignaturePublicKey = string(publicKey)
			}
			if err := Decrypt(t.Context(), req, nil); err != nil {
				t.Fatal(err)
			}
			assertRestoredTree(t, req.Destination, map[string][]byte{
				"sample/data.bin":    {0, 255, 1, 2, 127, 128},
				"sample/version.txt": []byte(sample.name + "\n"),
			}, []string{"sample", "sample/empty"})
			checkNoStage(t, root)
		})
	}
}
