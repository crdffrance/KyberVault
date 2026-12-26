package main

import (
	"path/filepath"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/lang"
	"github.com/crdffrance/KyberVault/internal/l10n"
)

type uiLanguage string

const (
	french             uiLanguage = "fr"
	english            uiLanguage = "en"
	languagePreference            = "interface-language"
)

func preferredLanguage(preference, host string) uiLanguage {
	switch uiLanguage(preference) {
	case french:
		return french
	case english:
		return english
	}
	if uiLanguage(host) == french {
		return french
	}
	return english
}

func (d *desktop) t(fr, en string) string {
	if d.language == english {
		return en
	}
	return fr
}

func (d *desktop) errorText(err error) string {
	return l10n.FormatError(err, d.language == english)
}

func (d *desktop) languageMenu() *fyne.Menu {
	fr := fyne.NewMenuItem("Français", func() { d.changeLanguage(french) })
	fr.Checked = d.language == french
	en := fyne.NewMenuItem("English", func() { d.changeLanguage(english) })
	en.Checked = d.language == english
	return fyne.NewMenu(d.t("Langue", "Language"), fr, en)
}

func (d *desktop) changeLanguage(value uiLanguage) {
	if d.job != nil || d.window.Canvas().Overlays().Top() != nil {
		return
	}
	if d.preferences != nil {
		d.preferences.SetString(languagePreference, string(value))
	}
	if d.language == value {
		return
	}

	previousEncrypt, previousRestore := d.encrypt, d.restore
	previousEncrypt.paranoPhrase = ""
	previousRestore.passphrase.SetText("")
	previousRestore.keyPassphrase.SetText("")
	restoreName := previousRestore.output.name.Text
	customRestoreName := previousRestore.archive != "" && restoreName != previousRestore.restoreFolderName(filepath.Base(previousRestore.archive))

	d.language = value
	d.buildWorkspace()
	d.encrypt.setCredentialMode(previousEncrypt.passphraseOnly)
	d.encrypt.setProtectionMode(previousEncrypt.mode)
	if previousEncrypt.recipient != "" {
		if err := d.encrypt.setRecipient(previousEncrypt.recipient); err != nil {
			d.chrome.showSelectionError(d.errorText(err))
			return
		}
	}
	if previousEncrypt.recoveryRecipient != "" {
		if err := d.encrypt.setRecoveryRecipient(previousEncrypt.recoveryRecipient); err != nil {
			d.chrome.showSelectionError(d.errorText(err))
			return
		}
	}
	d.encrypt.padding.SetChecked(previousEncrypt.padding.Checked)
	d.encrypt.compression.SetChecked(previousEncrypt.compression.Checked)
	if previousEncrypt.splitSize() != 0 {
		d.encrypt.split.SetSelected(previousEncrypt.split.Selected)
	}
	d.encrypt.recovery.SetChecked(previousEncrypt.recovery.Checked)
	d.encrypt.keyFile = previousEncrypt.keyFile
	if previousEncrypt.archiveOptions.Items[0].Open {
		d.encrypt.archiveOptions.Open(0)
	}
	if previousEncrypt.outputCustomized {
		if output, err := previousEncrypt.output.finalPath(); err == nil {
			d.encrypt.setOutputPath(output)
		}
	}
	if len(previousEncrypt.sources) > 0 {
		if err := d.encrypt.addSources(previousEncrypt.sources); err != nil {
			d.chrome.showSelectionError(d.errorText(err))
		}
	}
	d.encrypt.restoreRandomName(previousEncrypt)
	if previousRestore.archive != "" {
		d.restore.useArchive(previousRestore.archive, previousRestore.mode)
		d.restore.output.directory = previousRestore.output.directory
		d.restore.output.location.SetText(previousRestore.output.directory)
		if customRestoreName {
			d.restore.output.name.SetText(restoreName)
		}
		d.restore.outputExpanded = previousRestore.outputExpanded
		d.restore.key = previousRestore.key
		d.restore.updateKeyLabel()
		d.restore.keyFile = previousRestore.keyFile
		if d.restore.keyFile != "" {
			d.restore.keyFileLabel.SetText(filepath.Base(d.restore.keyFile))
		}
		d.restore.refresh()
	}
	d.updateView()
}

func currentHostLanguage() string {
	return lang.SystemLocale().LanguageString()
}
