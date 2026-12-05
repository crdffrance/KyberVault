package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/dialog"
	"github.com/crdffrance/KyberVault/internal/update"
)

func (d *desktop) checkUpdates(manual bool) {
	if d.job != nil || d.updating {
		if manual {
			dialog.ShowInformation(d.t("Mise à jour", "Update"),
				d.t("Terminez l’opération en cours avant de chercher une mise à jour.", "Finish the current operation before checking for updates."), d.window)
		}
		return
	}
	executable, err := os.Executable()
	if err == nil {
		executable, err = filepath.EvalSymlinks(executable)
	}
	if err != nil {
		if manual {
			d.showError(err)
		}
		return
	}
	platform, err := update.Platform(executable)
	build, buildErr := strconv.ParseUint(BuildNumber, 10, 64)
	if err != nil || buildErr != nil || Version == "dev" {
		if manual {
			dialog.ShowInformation(d.t("Mise à jour", "Update"),
				d.t("Les mises à jour automatiques sont disponibles pour les applications distribuées dans GitHub Releases sur une plateforme prise en charge.",
					"Automatic updates are available for supported applications distributed in GitHub Releases."), d.window)
		}
		return
	}
	selectedChannel := preferredUpdateChannel(d.preferences)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		candidate, err := update.CheckForChannel(ctx, Version, build, platform, selectedChannel)
		fyne.Do(func() {
			if selectedChannel != preferredUpdateChannel(d.preferences) {
				return
			}
			if err != nil {
				if manual {
					d.showError(fmt.Errorf("update check failed: %w", err))
				}
				return
			}
			if candidate == nil {
				if manual {
					dialog.ShowInformation(d.t("À jour", "Up to date"),
						d.t("Aucune mise à jour signée plus récente n’est disponible.", "No newer signed update is available."), d.window)
				}
				return
			}
			if d.job != nil || d.updating {
				return
			}
			prompt := dialog.NewConfirm(d.t("Mise à jour disponible", "Update available"),
				d.t("La version "+candidate.Manifest.Tag+" est disponible. CRDF KyberVault vérifiera sa signature et son empreinte avant installation, puis redémarrera. Installer maintenant ?",
					"Version "+candidate.Manifest.Tag+" is available. CRDF KyberVault will verify its signature and checksum before installation, then restart. Install now?"),
				func(accepted bool) {
					if accepted {
						d.installUpdate(candidate, executable)
					}
				}, d.window)
			prompt.SetConfirmText(d.t("Installer", "Install"))
			prompt.SetDismissText(d.t("Plus tard", "Later"))
			prompt.Show()
		})
	}()
}

func (d *desktop) installUpdate(candidate *update.Candidate, executable string) {
	if d.job != nil || d.updating || candidate == nil || candidate.Channel != preferredUpdateChannel(d.preferences) {
		return
	}
	d.updating = true
	progress := dialog.NewProgressInfinite(d.t("Mise à jour", "Update"),
		d.t("Téléchargement et vérification du paquet…", "Downloading and verifying the package…"), d.window)
	progress.Show()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		dir, err := update.Download(ctx, candidate)
		if err == nil {
			err = update.LaunchForChannel(dir, executable, candidate.Asset.Platform, candidate.Manifest.Tag, candidate.Channel)
			if err != nil {
				os.RemoveAll(dir)
			}
		}
		fyne.Do(func() {
			progress.Hide()
			if err != nil {
				d.updating = false
				d.showError(fmt.Errorf("update installation failed: %w", err))
				return
			}
			d.window.Close()
		})
	}()
}
