package main

import (
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/widget"
	"github.com/crdffrance/KyberVault/internal/vault"
)

func TestPassphraseCopyButtonsUseClipboardGuard(t *testing.T) {
	for _, tc := range []struct {
		name string
		open func(*desktop)
	}{
		{"passphrase", func(d *desktop) {
			d.encrypt.confirmPassphrase(vault.EncryptRequest{Mode: vault.ModePassphrase})
		}},
		{"cascade", func(d *desktop) {
			d.encrypt.confirmParano(vault.EncryptRequest{Mode: vault.ModeParano})
		}},
		{"identity", (*desktop).showKeyDialog},
		{"signing", (*desktop).showSigningKeyDialog},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app := test.NewApp()
			t.Cleanup(app.Quit)
			d := newDesktop(app.NewWindow("KyberVault"), app.Preferences())
			t.Cleanup(d.clipboardGuard.cancel)
			tc.open(d)
			var copyButton *widget.Button
			walkDialog(d.window.Canvas().Overlays().Top(), func(obj fyne.CanvasObject) {
				if button, ok := obj.(*widget.Button); ok && button.Text == d.t("Copier", "Copy") {
					copyButton = button
				}
			})
			if copyButton == nil {
				t.Fatal("dialog has no copy button")
			}
			test.Tap(copyButton)
			if app.Clipboard().Content() == "" || d.clipboardGuard.timer == nil {
				t.Fatal("copy button should copy a generated passphrase with a timeout")
			}
			d.clipboardGuard.clear()
			if app.Clipboard().Content() != "" {
				t.Fatal("passphrase remained after clipboard cleanup")
			}
		})
	}
}

func TestCopiedPassphraseExpiresFromLastCopy(t *testing.T) {
	app := test.NewApp()
	t.Cleanup(app.Quit)
	d := newDesktop(app.NewWindow("KyberVault"), app.Preferences())
	cb := app.Clipboard()
	synctest.Test(t, func(t *testing.T) {
		// The headless Fyne driver executes fyne.Do on the calling goroutine.
		// Queue events here to model the native driver's serialized UI thread.
		events := make(chan func(), 2)
		post := func(f func()) { events <- f }
		const phrase = "phrase de test"
		d.copy(phrase)
		d.clipboardGuard.arm(phrase, post)
		time.Sleep(29 * time.Second)
		synctest.Wait()
		if len(events) != 0 || cb.Content() != phrase {
			t.Fatal("passphrase missing before timeout")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if len(events) != 1 {
			t.Fatal("the first copy did not schedule cleanup")
		}
		d.copy(phrase)
		d.clipboardGuard.arm(phrase, post)
		(<-events)() // Stale callback for the first copy.
		time.Sleep(29 * time.Second)
		synctest.Wait()
		if len(events) != 0 || cb.Content() != phrase {
			t.Fatal("repeated copy did not restart timeout")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if len(events) != 1 {
			t.Fatal("the second copy did not schedule cleanup")
		}
		(<-events)()
		if cb.Content() != "" || d.clipboardGuard.timer != nil {
			t.Fatal("unchanged passphrase was not cleared after 30 seconds")
		}
	})
}

func TestClipboardPreservesNewContentAndCleansUpOnClose(t *testing.T) {
	app := test.NewApp()
	t.Cleanup(app.Quit)
	d := newDesktop(app.NewWindow("KyberVault"), app.Preferences())
	cb := app.Clipboard()
	synctest.Test(t, func(t *testing.T) {
		events := make(chan func(), 1)
		d.copy("test passphrase")
		d.clipboardGuard.arm("test passphrase", func(f func()) { events <- f })
		cb.SetContent("text from another application")
		time.Sleep(31 * time.Second)
		synctest.Wait()
		if len(events) != 1 {
			t.Fatal("clipboard check was not scheduled")
		}
		(<-events)()
		if cb.Content() != "text from another application" || d.clipboardGuard.timer != nil {
			t.Fatal("timeout must leave replacement text intact and release the guard")
		}
		d.copySecret("test passphrase")
		d.copy("public key")
		if cb.Content() != "public key" || d.clipboardGuard.timer != nil {
			t.Fatal("public key should replace the passphrase without retaining a timer")
		}
		d.copySecret("test passphrase")
		d.window.Close()
		if cb.Content() != "" || d.clipboardGuard.timer != nil {
			t.Fatal("closing the window should clear the copied passphrase")
		}
	})
}

func TestRandomVaultNamePreservesSuffixAndRestoresSelectionName(t *testing.T) {
	app := test.NewApp()
	t.Cleanup(app.Quit)
	app.Preferences().SetString(languagePreference, string(english))
	d := newDesktop(app.NewWindow("KyberVault"), app.Preferences())
	dir := t.TempDir()
	source := writeSelectionFile(t, filepath.Join(dir, "client.pdf"), nil)
	d.acceptSelection([]string{source})
	e := d.encrypt
	if e.randomName.Checked || e.output.name.Text != "client.pdf" {
		t.Fatal("random naming must be opt-in")
	}
	e.randomName.SetChecked(true)
	name := e.output.name.Text
	if name == "" || strings.Contains(name, "client") || strings.Contains(name, ".") {
		t.Fatal("random vault name revealed the source name or extension")
	}
	e.ultra.SetChecked(true)
	e.split.SetSelected("1 GiB")
	d.changeLanguage(french)
	e = d.encrypt
	if path, err := e.output.finalPath(); err != nil || !e.randomName.Checked || filepath.Base(path) != name+".tar.age.pgp.ascon.kvparts" {
		t.Fatalf("unexpected path after mode and language changes: %q, %v", path, err)
	}
	d.acceptSelection([]string{writeSelectionFile(t, filepath.Join(dir, "another.txt"), nil)})
	if e.output.name.Text != name {
		t.Fatal("editing the selection should keep the random name")
	}
	e.randomName.SetChecked(false)
	if e.output.name.Text != "Archive" {
		t.Fatal("disabling the option did not restore the current selection's default")
	}
	e.randomName.SetChecked(true)
	previous := e.output.name.Text
	d.clearSelection()
	d.acceptSelection([]string{source})
	if !e.randomName.Checked || e.output.name.Text == previous || e.output.name.Text == "client.pdf" {
		t.Fatal("new selection should get a fresh random name")
	}
	e.randomName.SetChecked(false)
	if e.output.name.Text != "client.pdf" {
		t.Fatal("the single file name should return when the option is disabled")
	}
}

func TestRandomVaultNamePreservesCustomDestination(t *testing.T) {
	app := test.NewApp()
	t.Cleanup(app.Quit)
	app.Preferences().SetString(languagePreference, string(french))
	d := newDesktop(app.NewWindow("KyberVault"), app.Preferences())
	d.acceptSelection([]string{writeSelectionFile(t, filepath.Join(t.TempDir(), "notes.txt"), nil)})
	d.encrypt.setOutputPath(filepath.Join(t.TempDir(), "custom.tar.age"))
	d.encrypt.randomName.SetChecked(true)
	folder := t.TempDir()
	d.encrypt.setOutputPath(filepath.Join(folder, d.encrypt.output.name.Text+".tar.age"))
	d.changeLanguage(english)
	if !d.encrypt.randomName.Checked {
		t.Fatal("moving to a new folder or switching language disabled random names")
	}
	d.encrypt.randomName.SetChecked(false)
	if path, err := d.encrypt.output.finalPath(); err != nil || path != filepath.Join(folder, "custom.tar.age") {
		t.Fatalf("lost custom name or latest destination: %q, %v", path, err)
	}
	d.encrypt.randomName.SetChecked(true)
	d.encrypt.setOutputPath(filepath.Join(folder, "edited.tar.age"))
	if d.encrypt.randomName.Checked || d.encrypt.output.name.Text != "edited" {
		t.Fatal("a manually chosen file name should override the random name")
	}
}
