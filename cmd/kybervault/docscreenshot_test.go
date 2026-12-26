//go:build docscreenshot

package main

import (
	"context"
	"image/png"
	"os"
	"path/filepath"
	"testing"
	"time"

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
	previousVersion := Version
	Version = "v0.1.4"
	t.Cleanup(func() { Version = previousVersion })
	if err := os.MkdirAll(output, 0o700); err != nil {
		t.Fatal(err)
	}

	fixture := t.TempDir()
	for _, language := range []uiLanguage{english, french} {
		root := filepath.Join(fixture, string(language))
		if err := os.Mkdir(root, 0o700); err != nil {
			t.Fatal(err)
		}
		fileName, folderName, vaultName := "Annual report.pdf", "Project notes", "Project.tar.age.pgp"
		vaultDirectory, restoreDirectory := "/Documents/Vaults", "/Documents/Restored"
		if language == french {
			fileName, folderName, vaultName = "Rapport annuel.pdf", "Notes du projet", "Projet.tar.age.pgp"
			vaultDirectory, restoreDirectory = "/Documents/Coffres", "/Documents/Restaurés"
		}
		file := filepath.Join(root, fileName)
		folder := filepath.Join(root, folderName)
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
		archive := filepath.Join(root, vaultName)
		if err := vault.Encrypt(context.Background(), vault.EncryptRequest{
			Sources:     []string{file},
			Destination: archive,
			Mode:        vault.ModeParano,
			Recipient:   identity.Recipient().String(),
			Passphrase:  "documentation fixture passphrase",
		}, nil); err != nil {
			t.Fatal(err)
		}

		app := test.NewApp()
		app.Settings().SetTheme(vaultTheme{Theme: theme.DefaultTheme(), appearance: appearanceLight})
		app.Preferences().SetString(languagePreference, string(language))
		window := app.NewWindow("CRDF KyberVault")
		window.Resize(fyne.NewSize(900, 725))
		d := newDesktop(window, app.Preferences())
		window.Show()
		captureDocumentationScreenshot(t, window, output, "home-"+string(language)+".png")
		settings, _ := d.newSettingsDialog()
		settings.Show()
		captureDocumentationScreenshot(t, window, output, "settings-"+string(language)+".png")
		settings.Hide()

		d.onDrop(fyne.Position{}, []fyne.URI{storage.NewFileURI(file), storage.NewFileURI(folder)})
		if err := d.encrypt.setRecipient(identity.Recipient().String()); err != nil {
			t.Fatal(err)
		}
		d.encrypt.parano.SetChecked(true)
		d.encrypt.padding.SetChecked(true)
		d.encrypt.setOutputPath(filepath.Join(vaultDirectory, vaultName))
		captureDocumentationScreenshot(t, window, output, "encrypt-parano-"+string(language)+".png")
		d.encrypt.ultra.SetChecked(true)
		d.encrypt.compression.SetChecked(true)
		d.encrypt.split.SetSelected("1 GiB")
		d.encrypt.recovery.SetChecked(true)
		d.encrypt.archiveOptions.Open(0)
		window.Resize(fyne.NewSize(960, 930))
		if path, err := d.encrypt.output.finalPath(); err != nil || filepath.Base(path) != vaultName+".ascon.kvparts" {
			t.Fatalf("Ultra Parano vault name = %q, %v", path, err)
		}
		d.encrypt.randomName.SetChecked(true)
		randomPath, err := d.encrypt.output.finalPath()
		if err != nil || randomPath == "" || d.encrypt.output.name.Text == "Project" || d.encrypt.output.name.Text == "Projet" {
			t.Fatal("random name did not replace the project name")
		}
		captureDocumentationScreenshot(t, window, output, "encrypt-ultra-"+string(language)+".png")
		window.Resize(fyne.NewSize(900, 725))

		d.encrypt.randomName.SetChecked(false)
		d.clearSelection()
		d.onDrop(fyne.Position{}, []fyne.URI{storage.NewFileURI(file)})
		d.encrypt.setProtectionMode(vault.ModePassphrase)
		d.encrypt.padding.SetChecked(false)
		d.encrypt.compression.SetChecked(false)
		d.encrypt.split.SetSelected(d.t("Un seul fichier", "One file"))
		d.encrypt.archiveOptions.Close(0)
		keyfile := filepath.Join(root, "Archive.kvkey")
		if err := vault.GenerateKeyFile(t.Context(), keyfile); err != nil {
			t.Fatal(err)
		}
		d.encrypt.keyFile = keyfile
		d.encrypt.output.directory = vaultDirectory
		d.encrypt.output.location.SetText(vaultDirectory)
		d.encrypt.refresh()
		if path, err := d.encrypt.output.finalPath(); err != nil || filepath.Base(path) != fileName+".tar.age" {
			t.Fatalf("single-file passphrase vault name = %q, %v", path, err)
		}
		captureDocumentationScreenshot(t, window, output, "encrypt-passphrase-"+string(language)+".png")

		d.onDrop(fyne.Position{}, []fyne.URI{storage.NewFileURI(archive)})
		if d.restore.archive != archive || d.restore.mode != vault.ModeParano {
			t.Fatal("the fixture archive was not recognized for decryption")
		}
		d.restore.output.directory = restoreDirectory
		d.restore.output.location.SetText(d.restore.output.directory)
		d.restore.refresh()
		captureDocumentationScreenshot(t, window, output, "decrypt-"+string(language)+".png")
		// Render the same allowlisted report shown after a failed restore.
		d.showDiagnostic(diagnosticFor(restoreJob, vault.Progress{Phase: "process", Total: 100, Processed: 64}, vault.ErrInsufficientSpace))
		captureDocumentationScreenshot(t, window, output, "diagnostic-"+string(language)+".png")
		app.Quit()

		// Sample transfer figures let us show a large job without a multi-GiB fixture.
		app = test.NewApp()
		app.Settings().SetTheme(vaultTheme{Theme: theme.DefaultTheme(), appearance: appearanceDark})
		app.Preferences().SetString(languagePreference, string(language))
		window = app.NewWindow("CRDF KyberVault")
		window.Resize(fyne.NewSize(930, 735))
		d = newDesktop(window, app.Preferences())
		window.Show()
		d.acceptSelection([]string{folder})
		d.encrypt.setProtectionMode(vault.ModePassphrase)
		d.encrypt.compression.SetChecked(true)
		d.encrypt.setOutputPath(filepath.Join(vaultDirectory, folderName+".tar.age"))
		d.start(encryptJob, "", func(_ context.Context, emit func(vault.Progress)) error {
			emit(vault.Progress{Phase: "verify", InputBytes: 2 << 30, OutputBytes: 1536 << 20})
			return nil
		}, nil, d.t("Coffre créé. Vos sources sont toujours à leur emplacement.", "Vault created. The source files are still in place."), vaultDirectory, nil)
		<-d.operationDone
		d.metrics.SetText(d.completionSummary(encryptJob, vault.Progress{InputBytes: 2 << 30, OutputBytes: 1536 << 20}, 16*time.Second))
		captureDocumentationScreenshot(t, window, output, "completion-"+string(language)+".png")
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
