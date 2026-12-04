package main

import (
	"os"
	"path/filepath"
	"testing"

	"fyne.io/fyne/v2/test"
	"github.com/crdffrance/KyberVault/internal/vault"
)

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
