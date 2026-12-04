//go:build docscreenshot

package main

import (
	"context"
	"image/png"
	"os"
	"path/filepath"
	"testing"

	"filippo.io/age"
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/storage"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/theme"
	"github.com/crdffrance/KyberVault/internal/vault"
)

// TestDocumentationScreenshots renders the actual Fyne workspace without a display server.
// It only writes images when an explicit output directory is provided.
func TestDocumentationScreenshots(t *testing.T) {
	output := os.Getenv("KYBERVAULT_SCREENSHOT_DIR")
	if output == "" {
		t.Skip("set KYBERVAULT_SCREENSHOT_DIR to render the documentation screenshots")
	}
	if err := os.MkdirAll(output, 0o700); err != nil {
		t.Fatal(err)
	}

	fixture := t.TempDir()
	file := filepath.Join(fixture, "Annual report.pdf")
	folder := filepath.Join(fixture, "Project notes")
	if err := os.WriteFile(file, []byte("Documentation screenshot fixture\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	identity, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(fixture, "Project.tar.age.pgp")
	if err := vault.Encrypt(context.Background(), vault.EncryptRequest{
		Sources:     []string{file},
		Destination: archive,
		Mode:        vault.ModeParano,
		Recipient:   identity.Recipient().String(),
		Passphrase:  "documentation fixture passphrase",
	}, nil); err != nil {
		t.Fatal(err)
	}

	for _, language := range []uiLanguage{english, french} {
		app := test.NewApp()
		app.Settings().SetTheme(vaultTheme{Theme: theme.DarkTheme()})
		app.Preferences().SetString(languagePreference, string(language))
		window := app.NewWindow("CRDF KyberVault")
		window.Resize(fyne.NewSize(900, 760))
		d := newDesktop(window, app.Preferences())
		window.Show()
		captureDocumentationScreenshot(t, window, output, "home-"+string(language)+".png")

		d.onDrop(fyne.Position{}, []fyne.URI{storage.NewFileURI(file), storage.NewFileURI(folder)})
		if err := d.encrypt.setRecipient(identity.Recipient().String()); err != nil {
			t.Fatal(err)
		}
		d.encrypt.parano.SetChecked(true)
		d.encrypt.padding.SetChecked(true)
		d.encrypt.setOutputPath(filepath.Join("/Documents/Vaults", "Project.tar.age.pgp"))
		captureDocumentationScreenshot(t, window, output, "encrypt-parano-"+string(language)+".png")

		d.onDrop(fyne.Position{}, []fyne.URI{storage.NewFileURI(archive)})
		if d.restore.archive != archive || d.restore.mode != vault.ModeParano {
			t.Fatal("the fixture archive was not recognized for decryption")
		}
		d.restore.output.directory = "/Documents/Restored"
		d.restore.output.location.SetText(d.restore.output.directory)
		d.restore.refresh()
		captureDocumentationScreenshot(t, window, output, "decrypt-"+string(language)+".png")
		app.Quit()
	}
}

func captureDocumentationScreenshot(t *testing.T, window fyne.Window, output, name string) {
	t.Helper()
	// The headless painter does not lay out newly shown icons during Capture.
	// Refresh the complete workspace after switching between encrypt and decrypt.
	window.Canvas().Content().Refresh()
	image := window.Canvas().Capture()
	if image == nil {
		t.Fatal("Fyne returned an empty screenshot")
	}
	file, err := os.Create(filepath.Join(output, name))
	if err != nil {
		t.Fatal(err)
	}
	if err := png.Encode(file, image); err != nil {
		file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
}
