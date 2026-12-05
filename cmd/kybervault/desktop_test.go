package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/storage"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/widget"
	"github.com/crdffrance/KyberVault/internal/vault"
)

func TestOperationCleanupRunsOnFailureAndCancellation(t *testing.T) {
	for _, canceled := range []bool{false, true} {
		name := "failure"
		if canceled {
			name = "cancellation"
		}
		t.Run(name, func(t *testing.T) {
			app := test.NewApp()
			t.Cleanup(app.Quit)
			d := newDesktop(app.NewWindow("KyberVault"), app.Preferences())
			done := make(chan struct{})
			run := func(ctx context.Context, _ func(vault.Progress)) error {
				if canceled {
					<-ctx.Done()
					return ctx.Err()
				}
				return errors.New("test failure")
			}
			d.start("working", run, nil, "", "", func() { close(done) })
			if canceled {
				d.cancelOperation()
			}
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("terminal operation did not clean up")
			}
			if d.job != nil {
				t.Fatal("cleanup ran before clearing the active operation")
			}
		})
	}
}

func TestValidOutputName(t *testing.T) {
	tests := []struct {
		input, suffix, want string
	}{
		{input: "Coffre", suffix: ".tar.age", want: "Coffre.tar.age"},
		{input: "Coffre.TAR.AGE.PGP", suffix: ".tar.age.pgp", want: "Coffre.tar.age.pgp"},
		{input: "Dossier restauré", want: "Dossier restauré"},
		{input: ".tar.age", suffix: ".tar.age"},
		{input: "../secret", suffix: ".tar.age"},
		{input: "annexes\\coffre", suffix: ".tar.age"},
		{input: "nom."},
	}
	for _, tt := range tests {
		got, err := validOutputName(tt.input, tt.suffix)
		if got != tt.want || (err != nil) != (tt.want == "") {
			t.Errorf("validOutputName(%q, %q) = %q, %v; want %q", tt.input, tt.suffix, got, err, tt.want)
		}
	}
}

func TestDisplayVersion(t *testing.T) {
	if got := displayVersion("v0.1.1-alpha.1"); got != "v0.1.1-alpha.1" {
		t.Fatalf("alpha version was truncated: %q", got)
	}
	if got := displayVersion("main-0123456789abcdef0123456789abcdef01234567"); got != "main-0123456789ab" {
		t.Fatalf("main version was not shortened for the header: %q", got)
	}
}

func TestVaultNameFollowsSingleSource(t *testing.T) {
	app := test.NewApp()
	t.Cleanup(app.Quit)
	d := newDesktop(app.NewWindow("KyberVault"), app.Preferences())
	root := t.TempDir()
	resolvedRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	file := writeSelectionFile(t, filepath.Join(root, "programme.exe"), []byte{0, 1, 2, 255})
	d.acceptSelection([]string{file})
	if got, err := d.encrypt.output.finalPath(); err != nil || got != filepath.Join(resolvedRoot, "programme.exe.tar.age") {
		t.Fatalf("single source vault path = %q, %v", got, err)
	}
	second := writeSelectionFile(t, filepath.Join(root, "notes.txt"), nil)
	d.acceptSelection([]string{second})
	if got, err := d.encrypt.output.finalPath(); err != nil || got != filepath.Join(resolvedRoot, "Archive.tar.age") {
		t.Fatalf("combined archive path = %q, %v", got, err)
	}
	d.encrypt.setOutputPath(filepath.Join(root, "Personnel.tar.age"))
	d.encrypt.refreshSources()
	if got, err := d.encrypt.output.finalPath(); err != nil || got != filepath.Join(root, "Personnel.tar.age") {
		t.Fatalf("custom vault path changed = %q, %v", got, err)
	}
}

func TestRestoreParanoAllowsExistingCredentialCombinations(t *testing.T) {
	app := test.NewApp()
	t.Cleanup(app.Quit)
	d := newDesktop(app.NewWindow("KyberVault"), app.Preferences())
	r := d.restore
	r.mode = vault.ModeParano
	r.archive = "coffre.tar.age.pgp"
	r.key = "sauvegarde.key.age"
	r.output.directory = t.TempDir()
	r.passphrase.SetText("phrase choisie ailleurs")
	r.keyPassphrase.SetText(r.passphrase.Text)
	r.unsignedConfirm.SetChecked(true)
	if r.submit.Disabled() {
		t.Fatal("the form rejected the existing Parano credentials before attempting decryption")
	}
}

func TestRestorePassphraseCascadesDoNotRequirePrivateKey(t *testing.T) {
	app := test.NewApp()
	t.Cleanup(app.Quit)
	d := newDesktop(app.NewWindow("KyberVault"), app.Preferences())
	r := d.restore
	for _, mode := range []vault.Mode{vault.ModeParano, vault.ModeUltraParano} {
		r.mode = mode
		r.archive = "coffre.tar.age.pgp"
		r.output.directory = t.TempDir()
		r.passphrase.SetText("phrase du coffre")
		r.unsignedConfirm.SetChecked(true)
		if r.submit.Disabled() || !r.keyBox.Visible() || !r.keyHint.Visible() || r.keyPassBox.Visible() {
			t.Fatalf("%s should offer passphrase-only restore with an optional key", mode)
		}
		r.key = "unused.key.age"
		r.updateKeyLabel()
		r.refresh()
		if !r.submit.Disabled() || !r.keyClear.Visible() {
			t.Fatalf("%s should require the backup phrase when a key is selected", mode)
		}
		test.Tap(r.keyClear)
		if r.key != "" || r.submit.Disabled() {
			t.Fatalf("%s should allow removing the optional key", mode)
		}
	}
}

func TestWritePublicKeyNeverReplacesDestination(t *testing.T) {
	path := filepath.Join(t.TempDir(), "public.txt")
	if err := writePublicKey(path, "public key"); err != nil {
		t.Fatal(err)
	}
	if err := writePublicKey(path, "replacement"); !errors.Is(err, os.ErrExist) {
		t.Fatalf("second export = %v; want existing destination error", err)
	}
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(payload) != "public key\n" {
		t.Fatalf("public key content = %q", payload)
	}
}

func TestWorkspaceRoutesFilesAndCoffres(t *testing.T) {
	app := test.NewApp()
	t.Cleanup(app.Quit)
	d := newDesktop(app.NewWindow("KyberVault"), app.Preferences())
	if !d.chrome.intro.Visible() || d.encrypt.action.Visible() || d.restore.action.Visible() {
		t.Fatal("an empty workspace should show only the input controls")
	}
	location := t.TempDir()
	folder := filepath.Join(location, "un dossier")
	if err := os.Mkdir(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(location, "un fichier")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	child := filepath.Join(folder, "enfant")
	if err := os.WriteFile(child, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	d.onDrop(fyne.Position{}, []fyne.URI{storage.NewFileURI(file), storage.NewFileURI(folder), storage.NewFileURI(child)})
	want := []string{file, folder}
	for i, path := range want {
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil {
			t.Fatal(err)
		}
		want[i] = resolved
	}
	if !slices.Equal(d.encrypt.sources, want) {
		t.Fatalf("sources = %v; want %v", d.encrypt.sources, want)
	}
	if d.chrome.intro.Visible() || !d.encrypt.action.Visible() || d.restore.action.Visible() {
		t.Fatal("a mixed file and directory batch should offer encryption only")
	}

	e := d.encrypt
	if e.mode != vault.ModeHybrid || !e.submit.Disabled() {
		t.Fatal("encryption should default to post-quantum and require a public key")
	}
	identity, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if err := e.setRecipient(identity.Recipient().String()); err != nil {
		t.Fatal(err)
	}
	if e.keyState.Truncation != fyne.TextTruncateOff || !strings.Contains(e.keyState.Text, e.fingerprint) {
		t.Fatal("the encryption form must show the complete recipient fingerprint")
	}
	if e.submit.Disabled() {
		t.Fatal("the encryption action is disabled with a valid public key")
	}
	e.setOutputPath(filepath.Join(location, "Projet.tar.age"))
	e.parano.SetChecked(true)
	if got, err := e.output.finalPath(); err != nil || e.mode != vault.ModeParano ||
		got != filepath.Join(location, "Projet.tar.age.pgp") {
		t.Fatalf("the Parano checkbox should enable the cascade and replace the suffix, got %q: %v", got, err)
	}
	e.parano.SetChecked(false)
	if e.mode != vault.ModeHybrid || e.output.suffix.Text != ".tar.age" {
		t.Fatal("unchecking Parano should return to post-quantum encryption")
	}
	e.ultra.SetChecked(true)
	if got, err := e.output.finalPath(); err != nil || e.mode != vault.ModeUltraParano || e.parano.Checked ||
		got != filepath.Join(location, "Projet.tar.age.pgp.ascon") {
		t.Fatalf("Ultra Parano should select its own cascade and suffix, got %q: %v", got, err)
	}
	e.parano.SetChecked(true)
	if e.mode != vault.ModeParano || e.ultra.Checked || e.output.suffix.Text != ".tar.age.pgp" {
		t.Fatal("selecting Parano should turn off Ultra Parano")
	}
	e.parano.SetChecked(false)

	archive := filepath.Join(location, "coffre.tar.age.pgp")
	err = vault.Encrypt(context.Background(), vault.EncryptRequest{
		Sources:     []string{file},
		Destination: archive,
		Mode:        vault.ModeParano,
		Recipient:   identity.Recipient().String(),
		Passphrase:  "phrase Parano de test",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	d.onDrop(fyne.Position{}, []fyne.URI{storage.NewFileURI(archive)})
	if d.restore.archive != archive || d.restore.mode != vault.ModeParano {
		t.Fatalf("archive not recognized: %q, %q", d.restore.archive, d.restore.mode)
	}
	if d.encrypt.action.Visible() || !d.restore.action.Visible() || !d.restore.passphraseBox.Visible() || !d.restore.keyBox.Visible() {
		t.Fatal("a Parano archive should offer decryption with its two credentials")
	}
	forged := filepath.Join(location, "invalide.tar.age")
	if err := os.WriteFile(forged, []byte("ce fichier n’est pas chiffré"), 0o600); err != nil {
		t.Fatal(err)
	}
	d.onDrop(fyne.Position{}, []fyne.URI{storage.NewFileURI(forged)})
	if !d.chrome.inputError.Visible() || d.restore.archive != archive {
		t.Fatal("an invalid archive should leave the current selection and explain the error")
	}
	d.clearSelection()
	if !d.chrome.intro.Visible() || d.restore.action.Visible() || d.chrome.inputError.Visible() {
		t.Fatal("clearing the archive should restore the landing state")
	}
}

func TestRemovingLastSourceClearsFeedback(t *testing.T) {
	app := test.NewApp()
	t.Cleanup(app.Quit)
	d := newDesktop(app.NewWindow("KyberVault"), app.Preferences())
	file := writeSelectionFile(t, filepath.Join(t.TempDir(), "document.txt"), nil)
	d.acceptSelection([]string{file})
	d.statusBox.Show()
	bad := writeSelectionFile(t, filepath.Join(t.TempDir(), "invalide.tar.age"), nil)
	d.acceptSelection([]string{bad})
	if !d.chrome.inputError.Visible() || len(d.encrypt.removeButtons) != 1 {
		t.Fatal("the invalid archive should leave the selected file and display an error")
	}
	test.Tap(d.encrypt.removeButtons[0].(*widget.Button))
	if !d.chrome.intro.Visible() || d.chrome.inputError.Visible() || d.statusBox.Visible() {
		t.Fatal("the landing state should not retain feedback from the previous selection")
	}
}
