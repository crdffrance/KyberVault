package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"fyne.io/fyne/v2/test"
	"github.com/crdffrance/KyberVault/internal/vault"
)

func TestFailedRestoreClearsEnteredPassphrases(t *testing.T) {
	app := test.NewApp()
	t.Cleanup(app.Quit)
	d := newDesktop(app.NewWindow("KyberVault"), app.Preferences())
	root := t.TempDir()
	archive := filepath.Join(root, "broken.tar.age")
	if err := os.WriteFile(archive, []byte("not a vault"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := d.restore
	r.archive, r.mode = archive, vault.ModeParano
	r.output.directory = root
	r.output.name.SetText("restored")
	r.passphrase.SetText("vault secret")
	r.passphrase.Password = false
	r.key = "unused.key.age"
	r.keyPassphrase.SetText("backup secret")
	r.keyPassphrase.Password = false
	r.unsignedConfirm.SetChecked(true)
	r.refresh()
	if r.submit.Disabled() {
		t.Fatal("restore could not start with the supplied dummy credentials")
	}
	r.submitRestore()
	select {
	case <-d.operationDone:
	case <-time.After(5 * time.Second):
		t.Fatal("restoration did not finish")
	}
	if d.job != nil || r.passphrase.Text != "" || r.keyPassphrase.Text != "" {
		t.Fatal("failed restoration retained its passphrase fields")
	}
	if !r.passphrase.Password || !r.keyPassphrase.Password {
		t.Fatal("failed restoration left its passphrase fields revealed")
	}
}

func TestUnsignedVaultRequiresExplicitAcknowledgement(t *testing.T) {
	app := test.NewApp()
	t.Cleanup(app.Quit)
	d := newDesktop(app.NewWindow("KyberVault"), app.Preferences())
	root := t.TempDir()
	first := filepath.Join(root, "first.tar.age")
	second := filepath.Join(root, "second.tar.age")

	d.restore.useArchive(first, vault.ModePassphrase)
	d.restore.passphrase.SetText("a test passphrase")
	if !d.restore.unsignedConfirm.Visible() || d.restore.signingConfirm.Visible() {
		t.Fatal("unsigned vault must show only the unsigned acknowledgement")
	}
	if !d.restore.submit.Disabled() {
		t.Fatal("unsigned vault was ready without acknowledging the missing signature")
	}
	d.restore.unsignedConfirm.SetChecked(true)
	if d.restore.submit.Disabled() {
		t.Fatal("unsigned vault remained disabled after explicit acknowledgement")
	}

	d.restore.useArchive(second, vault.ModePassphrase)
	d.restore.passphrase.SetText("a test passphrase")
	if d.restore.unsignedConfirm.Checked || !d.restore.submit.Disabled() {
		t.Fatal("acknowledgement was reused for another vault")
	}

	signed := filepath.Join(root, "signed.tar.age")
	if err := os.WriteFile(signed+".sig", []byte("test sidecar"), 0o600); err != nil {
		t.Fatal(err)
	}
	d.restore.useArchive(signed, vault.ModePassphrase)
	if d.restore.unsignedConfirm.Visible() || !d.restore.signingConfirm.Visible() {
		t.Fatal("signed vault must require signer verification instead")
	}
}

func TestRestoreRequestsKeyfileWhenVaultHeaderRequiresIt(t *testing.T) {
	app := test.NewApp()
	t.Cleanup(app.Quit)
	d := newDesktop(app.NewWindow("KyberVault"), app.Preferences())
	root := t.TempDir()
	source := writeSelectionFile(t, filepath.Join(root, "file.txt"), []byte("contents"))
	keyfile := filepath.Join(root, "factor.kvkey")
	if err := vault.GenerateKeyFile(t.Context(), keyfile); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(root, "file.tar.age")
	if err := vault.Encrypt(t.Context(), vault.EncryptRequest{
		Sources: []string{source}, Destination: archive, Mode: vault.ModePassphrase,
		Passphrase: "restore keyfile test", KeyFile: keyfile,
	}, nil); err != nil {
		t.Fatal(err)
	}
	d.restore.useArchive(archive, vault.ModePassphrase)
	if !d.restore.requiresKeyFile || !d.restore.keyFileBox.Visible() {
		t.Fatal("restore form did not request the keyfile")
	}
	d.restore.passphrase.SetText("restore keyfile test")
	d.restore.unsignedConfirm.SetChecked(true)
	if !d.restore.submit.Disabled() {
		t.Fatal("restore could start without the required keyfile")
	}
	d.restore.keyFile = keyfile
	d.restore.refresh()
	if d.restore.submit.Disabled() {
		t.Fatal("restore remained disabled with both factors supplied")
	}
}
