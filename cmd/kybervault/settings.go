package main

import (
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
	"github.com/crdffrance/KyberVault/internal/update"
)

type appearance string

const (
	appearanceSystem        appearance = "system"
	appearanceLight         appearance = "light"
	appearanceDark          appearance = "dark"
	appearancePreference               = "interface-appearance"
	startupUpdatePreference            = "check-updates-on-startup"
	updateChannelPreference            = "update-channel"
	notificationPreference             = "vault-notifications"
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

func preferredUpdateChannel(prefs fyne.Preferences) string {
	if prefs != nil {
		return update.EffectiveChannel(Version, prefs.String(updateChannelPreference))
	}
	return update.EffectiveChannel(Version, "")
}

type settingsForm struct {
	notifications *widget.Check
	language      *widget.Select
	appearance    *widget.Select
	updates       *widget.Check
	channel       *widget.Select
	systemName    string
	lightName     string
	darkName      string
	stableName    string
	betaName      string
	alphaName     string
	content       fyne.CanvasObject
}

func (d *desktop) newSettingsForm() *settingsForm {
	f := &settingsForm{
		systemName: d.t("Suivre le système", "Follow system"),
		lightName:  d.t("Clair", "Light"),
		darkName:   d.t("Sombre", "Dark"),
		stableName: d.t("Stable", "Stable"),
		betaName:   d.t("Bêta", "Beta"),
		alphaName:  d.t("Alpha", "Alpha"),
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
	f.notifications = widget.NewCheck(d.t("Notifier la fin du chiffrement ou du déchiffrement", "Notify me when encryption or decryption finishes"), nil)
	f.notifications.SetChecked(notificationsEnabled(d.preferences))
	f.updates = widget.NewCheck(d.t("Vérifier au démarrage", "Check when the app opens"), nil)
	f.updates.SetChecked(checkUpdatesOnStartup(d.preferences))
	f.channel = widget.NewSelect([]string{f.stableName, f.betaName, f.alphaName}, nil)
	switch preferredUpdateChannel(d.preferences) {
	case "stable":
		f.channel.SetSelected(f.stableName)
	case "beta":
		f.channel.SetSelected(f.betaName)
	case "alpha":
		f.channel.SetSelected(f.alphaName)
	case "main":
		f.channel.Options = []string{d.t("Développement (main)", "Development (main)")}
		f.channel.SetSelected(f.channel.Options[0])
		f.channel.Disable()
	default:
		f.channel.Options = []string{d.t("Non disponible", "Unavailable")}
		f.channel.SetSelected(f.channel.Options[0])
		f.channel.Disable()
	}
	updateHint := wrappingLabel(d.t(
		"Bêta inclut Stable. Alpha inclut les deux. Seules les versions plus récentes et signées sont proposées. Le canal Développement exige une installation manuelle pour en changer.",
		"Beta includes Stable. Alpha includes both. Only newer signed versions are offered. Switching to or from Development requires manual installation.",
	))
	updateHint.Importance = widget.LowImportance
	interfaceForm := widget.NewForm(
		widget.NewFormItem(d.t("Langue", "Language"), f.language),
		widget.NewFormItem(d.t("Apparence", "Appearance"), f.appearance),
	)
	f.content = container.NewVBox(
		widget.NewLabelWithStyle(d.t("Interface", "Interface"), fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		interfaceForm,
		f.notifications,
		widget.NewSeparator(),
		widget.NewLabelWithStyle(d.t("Mises à jour", "Updates"), fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		widget.NewForm(widget.NewFormItem(d.t("Canal", "Channel"), f.channel)),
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
		d.preferences.SetBool(notificationPreference, f.notifications.Checked)
		d.preferences.SetBool(startupUpdatePreference, f.updates.Checked)
		d.preferences.SetString(appearancePreference, string(selectedAppearance))
		if channel := update.EffectiveChannel(Version, ""); channel != "" && channel != "main" {
			switch f.channel.Selected {
			case f.stableName:
				d.preferences.SetString(updateChannelPreference, "stable")
			case f.betaName:
				d.preferences.SetString(updateChannelPreference, "beta")
			case f.alphaName:
				d.preferences.SetString(updateChannelPreference, "alpha")
			}
		}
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
	popup.Resize(fyne.NewSize(520, 465))
	return popup, f
}

func (d *desktop) showSettingsDialog() {
	if d.job != nil || d.updating || d.window.Canvas().Overlays().Top() != nil {
		return
	}
	popup, _ := d.newSettingsDialog()
	popup.Show()
}
