package main

import (
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

type appearance string

const (
	appearanceSystem        appearance = "system"
	appearanceLight         appearance = "light"
	appearanceDark          appearance = "dark"
	appearancePreference               = "interface-appearance"
	startupUpdatePreference            = "check-updates-on-startup"
)

func preferredAppearance(prefs fyne.Preferences) appearance {
	if prefs != nil {
		switch appearance(prefs.String(appearancePreference)) {
		case appearanceLight:
			return appearanceLight
		case appearanceDark:
			return appearanceDark
		}
	}
	return appearanceSystem
}

func checkUpdatesOnStartup(prefs fyne.Preferences) bool {
	return prefs == nil || prefs.BoolWithFallback(startupUpdatePreference, true)
}

type settingsForm struct {
	language   *widget.Select
	appearance *widget.Select
	updates    *widget.Check
	systemName string
	lightName  string
	darkName   string
	content    fyne.CanvasObject
}

func (d *desktop) newSettingsForm() *settingsForm {
	f := &settingsForm{
		systemName: d.t("Suivre le système", "Follow system"),
		lightName:  d.t("Clair", "Light"),
		darkName:   d.t("Sombre", "Dark"),
	}
	f.language = widget.NewSelect([]string{"English", "Français"}, nil)
	if d.language == french {
		f.language.SetSelected("Français")
	} else {
		f.language.SetSelected("English")
	}
	f.appearance = widget.NewSelect([]string{f.systemName, f.lightName, f.darkName}, nil)
	switch preferredAppearance(d.preferences) {
	case appearanceLight:
		f.appearance.SetSelected(f.lightName)
	case appearanceDark:
		f.appearance.SetSelected(f.darkName)
	default:
		f.appearance.SetSelected(f.systemName)
	}
	f.updates = widget.NewCheck(d.t("Vérifier au démarrage", "Check when the app opens"), nil)
	f.updates.SetChecked(checkUpdatesOnStartup(d.preferences))
	updateHint := wrappingLabel(d.t(
		"La vérification contacte GitHub Releases. Une installation demande toujours votre accord et un paquet signé valide.",
		"The check contacts GitHub Releases. Installation always requires your consent and a valid signed package.",
	))
	updateHint.Importance = widget.LowImportance
	interfaceForm := widget.NewForm(
		widget.NewFormItem(d.t("Langue", "Language"), f.language),
		widget.NewFormItem(d.t("Apparence", "Appearance"), f.appearance),
	)
	f.content = container.NewVBox(
		widget.NewLabelWithStyle(d.t("Interface", "Interface"), fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		interfaceForm,
		widget.NewSeparator(),
		widget.NewLabelWithStyle(d.t("Mises à jour", "Updates"), fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		f.updates,
		updateHint,
	)
	return f
}

func (f *settingsForm) save(d *desktop) {
	selectedAppearance := appearanceSystem
	switch f.appearance.Selected {
	case f.lightName:
		selectedAppearance = appearanceLight
	case f.darkName:
		selectedAppearance = appearanceDark
	}
	if d.preferences != nil {
		d.preferences.SetBool(startupUpdatePreference, f.updates.Checked)
		d.preferences.SetString(appearancePreference, string(selectedAppearance))
	}
	fyne.CurrentApp().Settings().SetTheme(vaultTheme{Theme: theme.DefaultTheme(), appearance: selectedAppearance})
	if f.language.Selected == "Français" {
		d.changeLanguage(french)
	} else {
		d.changeLanguage(english)
	}
}

func (d *desktop) newSettingsDialog() (*dialog.ConfirmDialog, *settingsForm) {
	f := d.newSettingsForm()
	popup := dialog.NewCustomConfirm(d.t("Réglages", "Settings"), d.t("Enregistrer", "Save"),
		d.t("Annuler", "Cancel"), f.content, func(saved bool) {
			if saved {
				f.save(d)
			}
		}, d.window)
	popup.Resize(fyne.NewSize(460, 315))
	return popup, f
}

func (d *desktop) showSettingsDialog() {
	if d.job != nil || d.updating || d.window.Canvas().Overlays().Top() != nil {
		return
	}
	popup, _ := d.newSettingsDialog()
	popup.Show()
}
