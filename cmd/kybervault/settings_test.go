package main

import (
	"strings"
	"testing"

	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/theme"
)

func TestStartupUpdatePreferenceDefaultsOnAndPersistsOff(t *testing.T) {
	app := test.NewApp()
	t.Cleanup(app.Quit)
	prefs := app.Preferences()
	if !checkUpdatesOnStartup(nil) || !checkUpdatesOnStartup(prefs) {
		t.Fatal("startup update checks must be enabled for new installations")
	}
	prefs.SetBool(startupUpdatePreference, false)
	if checkUpdatesOnStartup(prefs) {
		t.Fatal("disabled startup check was ignored")
	}
	prefs.SetBool(startupUpdatePreference, true)
	if !checkUpdatesOnStartup(prefs) {
		t.Fatal("re-enabled startup check was ignored")
	}
}

func TestSettingsSaveAndCancel(t *testing.T) {
	previousVersion := Version
	Version = "v0.1.1-beta.2"
	t.Cleanup(func() { Version = previousVersion })
	app := test.NewApp()
	t.Cleanup(app.Quit)
	prefs := app.Preferences()
	prefs.SetString(languagePreference, "en")
	d := newDesktop(app.NewWindow("KyberVault"), prefs)

	cancelled, cancelForm := d.newSettingsDialog()
	if !cancelForm.updates.Checked || cancelForm.appearance.Selected != cancelForm.systemName || cancelForm.channel.Selected != cancelForm.betaName {
		t.Fatal("new user settings should use system appearance and enable update checks")
	}
	cancelled.Show()
	cancelForm.updates.SetChecked(false)
	cancelForm.appearance.SetSelected(cancelForm.darkName)
	cancelForm.channel.SetSelected(cancelForm.alphaName)
	cancelled.Hide()
	if !checkUpdatesOnStartup(prefs) || preferredAppearance(prefs) != appearanceSystem || preferredUpdateChannel(prefs) != "beta" {
		t.Fatal("cancelling settings changed stored preferences")
	}

	saved, form := d.newSettingsDialog()
	saved.Show()
	form.language.SetSelected("Français")
	form.appearance.SetSelected(form.lightName)
	form.updates.SetChecked(false)
	form.channel.SetSelected(form.alphaName)
	saved.Confirm()
	if checkUpdatesOnStartup(prefs) || preferredAppearance(prefs) != appearanceLight || d.language != french || preferredUpdateChannel(prefs) != "alpha" {
		t.Fatal("saving settings did not update language, appearance and startup checks")
	}
	if prefs.String(languagePreference) != "fr" {
		t.Fatal("language change was not persisted")
	}
	if got := app.Settings().Theme().Color(theme.ColorNameBackground, theme.VariantDark); got != (vaultTheme{Theme: theme.DefaultTheme(), appearance: appearanceLight}).Color(theme.ColorNameBackground, theme.VariantDark) {
		t.Fatal("saved appearance was not applied to the live app")
	}

	reopened, restored := d.newSettingsDialog()
	if restored.updates.Checked || restored.appearance.Selected != restored.lightName || restored.language.Selected != "Français" || restored.channel.Selected != restored.alphaName {
		t.Fatal("saved settings were not restored on reopening")
	}
	reopened.Hide()
}

func TestUnknownAppearanceFallsBackToSystem(t *testing.T) {
	app := test.NewApp()
	t.Cleanup(app.Quit)
	app.Preferences().SetString(appearancePreference, "unexpected")
	if preferredAppearance(app.Preferences()) != appearanceSystem {
		t.Fatal("unknown appearance should follow the system")
	}
}

func TestSettingsChannelFollowsInstalledBuildWhenPreferenceInvalid(t *testing.T) {
	previousVersion := Version
	t.Cleanup(func() { Version = previousVersion })
	app := test.NewApp()
	t.Cleanup(app.Quit)
	prefs := app.Preferences()
	prefs.SetString(updateChannelPreference, "unexpected")
	d := newDesktop(app.NewWindow("KyberVault"), prefs)
	Version = "v0.1.1-beta.2"
	if form := d.newSettingsForm(); form.channel.Disabled() || form.channel.Selected != form.betaName {
		t.Fatal("an invalid preference must fall back to the installed beta channel")
	}
	Version = "main-" + strings.Repeat("a", 40)
	if form := d.newSettingsForm(); !form.channel.Disabled() || preferredUpdateChannel(prefs) != "main" {
		t.Fatal("development builds must keep their separate update channel")
	}
}
