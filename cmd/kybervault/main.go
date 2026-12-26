package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"image/color"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/dialog"
	fynedesktop "fyne.io/fyne/v2/driver/desktop"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
	"github.com/crdffrance/KyberVault/internal/l10n"
	"github.com/crdffrance/KyberVault/internal/memoryguard"
	"github.com/crdffrance/KyberVault/internal/update"
	"github.com/crdffrance/KyberVault/internal/vault"
)

var Version = "dev"
var BuildNumber = "0"

func main() {
	memoryguard.ProtectProcess()
	version := flag.Bool("version", false, "show the version")
	smokeTest := flag.Bool("smoke-test", false, "check that the desktop app starts")
	applyUpdate := flag.Bool("apply-update", false, "apply a verified update")
	updateDir := flag.String("update-dir", "", "staged update directory")
	updateTarget := flag.String("update-target", "", "installed executable or application")
	updatePlatform := flag.String("update-platform", "", "update package platform")
	updateTag := flag.String("update-tag", "", "update release tag")
	updateChannel := flag.String("update-channel", "", "selected update channel")
	flag.Parse()
	if *version {
		fmt.Printf("CRDF KyberVault %s\n", Version)
		return
	}
	if *applyUpdate {
		build, _ := strconv.ParseUint(BuildNumber, 10, 64)
		time.Sleep(2 * time.Second)
		if err := update.ApplyForChannel(*updateDir, *updateTarget, *updatePlatform, *updateTag, Version, build, *updateChannel); err != nil {
			fmt.Fprintln(os.Stderr, "CRDF KyberVault update failed:", err)
			os.Exit(1)
		}
		return
	}

	appID := "fr.crdf.kybervault"
	if *smokeTest {
		appID = "" // Skip creating the application's persistent Fyne storage.
		deadline := time.AfterFunc(15*time.Second, func() {
			fmt.Fprintln(os.Stderr, "CRDF KyberVault startup timed out.")
			os.Exit(1)
		})
		defer deadline.Stop()
	}
	a := app.NewWithID(appID)
	var prefs fyne.Preferences
	if !*smokeTest {
		prefs = a.Preferences()
	}
	a.Settings().SetTheme(vaultTheme{Theme: theme.DefaultTheme(), appearance: preferredAppearance(prefs)})
	a.SetIcon(brandLogo)
	w := a.NewWindow("CRDF KyberVault")
	d := newDesktop(w, prefs)
	if runtime.GOOS == "linux" {
		// A session bus call can block while the notification daemon starts.
		d.sendNotification = func(n *fyne.Notification) { go a.SendNotification(n) }
	}
	if !*smokeTest && checkUpdatesOnStartup(prefs) {
		time.AfterFunc(5*time.Second, func() {
			fyne.Do(func() {
				if checkUpdatesOnStartup(prefs) {
					d.checkUpdates(false)
				}
			})
		})
	}
	w.Resize(fyne.NewSize(860, 600))
	if flag.NArg() != 0 && !*smokeTest {
		d.acceptSelection(flag.Args())
	}
	started := false
	if *smokeTest {
		a.Lifecycle().SetOnStarted(func() {
			started = true
			time.AfterFunc(500*time.Millisecond, func() { fyne.Do(w.Close) })
		})
	}
	w.ShowAndRun()
	if *smokeTest && !started {
		fmt.Fprintln(os.Stderr, "CRDF KyberVault did not start.")
		os.Exit(1)
	}
}

type desktop struct {
	clipboardGuard    secretClipboard
	progressAnimation *fyne.Animation
	sendNotification  func(*fyne.Notification)
	window            fyne.Window
	preferences       fyne.Preferences
	language          uiLanguage
	encrypt           *encryptView
	restore           *restoreView
	chrome            *workspaceChrome
	statusBox         *fyne.Container
	status            *widget.Label
	metrics           *widget.Label
	progress          *widget.ProgressBar
	working           *widget.ProgressBarInfinite
	cancel            *widget.Button
	reveal            *widget.Button
	job               *operation
	operationDone     chan struct{}
	progressRate      progressTracker
	closeAfterJob     bool
	updating          bool
}

type operation struct {
	cancel        context.CancelFunc
	nativePercent int
}

func newDesktop(w fyne.Window, prefs fyne.Preferences) *desktop {
	var language string
	if prefs != nil {
		language = prefs.String(languagePreference)
	}
	d := &desktop{
		sendNotification: fyne.CurrentApp().SendNotification,
		window:           w,
		preferences:      prefs,
		language:         preferredLanguage(language, currentHostLanguage()),
	}
	d.buildWorkspace()
	w.SetOnDropped(d.onDrop)
	w.SetOnClosed(d.clipboardGuard.clear)
	w.SetCloseIntercept(func() {
		if d.job == nil {
			w.Close()
			return
		}
		popup := dialog.NewConfirm(
			d.t("Opération en cours", "Operation in progress"),
			d.t("Annuler l’opération et quitter après le nettoyage des fichiers temporaires ?", "Cancel the operation and quit after removing temporary files?"),
			func(ok bool) {
				if ok && d.job != nil {
					d.closeAfterJob = true
					d.cancelOperation()
				}
			}, w,
		)
		popup.SetConfirmText(d.t("Annuler et quitter", "Cancel and quit"))
		popup.SetDismissText(d.t("Continuer", "Continue"))
		popup.Show()
	})
	return d
}

func (d *desktop) buildWorkspace() {
	d.status = wrappingLabel("")
	d.metrics = wrappingLabel("")
	d.metrics.Hide()
	d.progress = widget.NewProgressBar()
	d.working = widget.NewProgressBarInfinite()
	d.working.Stop()
	d.cancel = widget.NewButton(d.t("Annuler", "Cancel"), d.cancelOperation)
	d.reveal = widget.NewButtonWithIcon(d.t("Ouvrir le dossier", "Open folder"), theme.FolderOpenIcon(), nil)
	d.statusBox = operationStatus(d)
	d.statusBox.Hide()

	d.encrypt = newEncryptView(d)
	d.restore = newRestoreView(d)
	d.chrome = newWorkspaceChrome(d)
	d.updateView()
	d.window.SetMainMenu(d.mainMenu())
}

func (d *desktop) mainMenu() *fyne.MainMenu {
	filePicker := fyne.NewMenuItem(d.t("Choisir un fichier…", "Choose a file…"), d.chooseFile)
	filePicker.Shortcut = &fynedesktop.CustomShortcut{
		KeyName:  fyne.KeyO,
		Modifier: fyne.KeyModifierShortcutDefault,
	}
	folderPicker := fyne.NewMenuItem(d.t("Ajouter un dossier…", "Add a folder…"), d.chooseFolder)
	folderPicker.Shortcut = &fynedesktop.CustomShortcut{
		KeyName: fyne.KeyO, Modifier: fyne.KeyModifierShortcutDefault | fyne.KeyModifierShift,
	}
	file := fyne.NewMenu(
		d.t("Fichier", "File"),
		filePicker,
		folderPicker,
		fyne.NewMenuItem(d.t("Signer un coffre…", "Sign a vault…"), d.chooseVaultToSign),
	)
	keys := fyne.NewMenu(d.t("Clés", "Keys"),
		fyne.NewMenuItem(d.t("Créer une clé post-quantique…", "Create a post-quantum key…"), d.showKeyDialog),
		fyne.NewMenuItem(d.t("Créer une clé de signature…", "Create a signing key…"), d.showSigningKeyDialog))
	updates := fyne.NewMenu(d.t("Mises à jour", "Updates"),
		fyne.NewMenuItem(d.t("Vérifier les mises à jour…", "Check for updates…"), func() { d.checkUpdates(true) }))
	preferences := fyne.NewMenuItem(d.t("Préférences…", "Preferences…"), d.showSettingsDialog)
	preferences.Shortcut = &fynedesktop.CustomShortcut{KeyName: fyne.KeyComma, Modifier: fyne.KeyModifierShortcutDefault}
	settings := fyne.NewMenu(d.t("Réglages", "Settings"), preferences)
	help := fyne.NewMenu(d.t("Aide", "Help"),
		fyne.NewMenuItem(d.t("À propos de KyberVault…", "About KyberVault…"), d.showAbout))
	return fyne.NewMainMenu(file, keys, updates, settings, d.languageMenu(), help)
}

func (d *desktop) showAbout() {
	dialog.ShowInformation(d.t("À propos de CRDF KyberVault", "About CRDF KyberVault"),
		fmt.Sprintf("CRDF KyberVault %s\nBuild %s\nwww.crdf.fr", Version, BuildNumber), d.window)
}

func (d *desktop) chooseFile() {
	if d.job == nil && !d.updating && d.window.Canvas().Overlays().Top() == nil {
		d.pickFile(d.t("Choisir un fichier ou un coffre", "Choose a file or archive"), func(path string) { d.acceptSelection([]string{path}) })
	}
}

func (d *desktop) chooseFolder() {
	if d.job == nil && !d.updating && d.window.Canvas().Overlays().Top() == nil {
		d.pickFolder(d.t("Ajouter un dossier", "Add a folder"), func(path string) { d.acceptSelection([]string{path}) })
	}
}

func (d *desktop) onDrop(_ fyne.Position, uris []fyne.URI) {
	if d.job != nil || len(uris) == 0 || d.window.Canvas().Overlays().Top() != nil {
		return
	}
	paths := make([]string, 0, len(uris))
	for _, uri := range uris {
		path, err := localPath(uri)
		if err != nil {
			d.chrome.showSelectionError(d.errorText(err))
			return
		}
		paths = append(paths, path)
	}
	d.acceptSelection(paths)
}

func (d *desktop) acceptSelection(paths []string) {
	if err := d.routeSelection(paths); err != nil {
		d.chrome.showSelectionError(d.errorText(err))
	}
}

func (d *desktop) routeSelection(paths []string) error {
	if d.job != nil || d.updating {
		return nil
	}
	incoming, err := resolveSelection(paths)
	if err != nil {
		return err
	}
	if incoming.archive != "" {
		d.encrypt.clearSources()
		d.restore.useArchive(incoming.archive, incoming.mode)
	} else {
		if err := d.encrypt.addSources(incoming.sources); err != nil {
			return err
		}
		d.restore.clearArchive()
	}
	d.selectionUpdated()
	d.chrome.viewport.ScrollToTop()
	return nil
}

func (d *desktop) clearSelection() {
	if d.job != nil || d.updating {
		return
	}
	d.encrypt.clearSources()
	d.restore.clearArchive()
	d.selectionUpdated()
	d.chrome.viewport.ScrollToTop()
}

func (d *desktop) selectionUpdated() {
	d.chrome.showSelectionError("")
	d.statusBox.Hide()
	d.updateView()
}

func (d *desktop) updateView() {
	if d.chrome != nil {
		d.chrome.update(d)
	}
}

func (d *desktop) showError(err error) {
	d.showFailure(err, diagnosticFor(otherJob, vault.Progress{}, err))
}

func (d *desktop) start(
	kind jobKind,
	message string,
	run func(context.Context, func(vault.Progress)) error,
	onSuccess func(),
	successMessage, folder string,
	onDone func(),
) {
	if d.job != nil || d.updating {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	job := &operation{cancel: cancel, nativePercent: -1}
	d.job = job
	d.operationDone = make(chan struct{})
	done := d.operationDone
	d.status.SetText(message)
	d.progressRate = progressTracker{}
	d.metrics.Hide()
	d.statusBox.Show()
	d.progress.Hide()
	d.working.Show()
	d.working.Start()
	d.cancel.Enable()
	d.cancel.Show()
	d.reveal.Hide()
	d.reveal.OnTapped = nil
	d.encrypt.refresh()
	d.restore.refresh()
	d.updateView()

	go func() {
		started := time.Now()
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		go func() {
			for {
				select {
				case <-ticker.C:
					fyne.Do(func() {
						if d.job == job && dataPhase(d.progressRate.phase) {
							d.refreshMetrics(d.progressRate.lastProgress, time.Now())
						}
					})
				case <-ctx.Done():
					return
				}
			}
		}()
		var lastPhase string
		var lastUpdate time.Time
		var lastProgress vault.Progress
		err := run(ctx, func(update vault.Progress) {
			lastProgress = update
			now := time.Now()
			if update.Phase == lastPhase && now.Sub(lastUpdate) < 90*time.Millisecond {
				return
			}
			lastPhase, lastUpdate = update.Phase, now
			fyne.Do(func() {
				if d.job == job && ctx.Err() == nil {
					d.displayProgress(update)
				}
			})
		})
		elapsed := time.Since(started)
		fyne.Do(func() {
			defer close(done)
			cancel()
			d.stopProgressAnimation()
			d.setNativePercent(-1)
			d.job = nil
			d.working.Stop()
			d.working.Hide()
			d.progress.Hide()
			d.metrics.Hide()
			d.cancel.Hide()
			if onDone != nil {
				onDone()
			}
			if d.closeAfterJob {
				d.window.Close()
				return
			}
			if err == nil {
				d.status.SetText(successMessage)
				if kind.isVault() {
					d.metrics.SetText(d.completionSummary(kind, lastProgress, elapsed))
					d.metrics.Show()
				}
				if folder != "" {
					d.reveal.OnTapped = func() { d.openFolder(folder) }
					d.reveal.Show()
				}
				if onSuccess != nil {
					onSuccess()
				}
			} else if errors.Is(err, context.Canceled) {
				d.status.SetText(d.t("Opération annulée. Vous pouvez reprendre avec la même sélection.", "Operation canceled. You can try again with the same selection."))
			} else {
				d.status.SetText(d.t("Échec de l’opération. Vous pouvez corriger les paramètres puis réessayer.", "Operation failed. Check your settings and try again."))
				d.showFailure(err, diagnosticFor(kind, lastProgress, err))
			}
			d.notifyCompletion(kind, err)
			d.encrypt.refresh()
			d.restore.refresh()
			d.updateView()
		})
	}()
}

func (d *desktop) cancelOperation() {
	if d.job == nil {
		return
	}
	d.cancel.Disable()
	d.status.SetText(d.t("Annulation en cours…", "Canceling…"))
	d.job.cancel()
}

func (d *desktop) displayProgress(update vault.Progress) {
	previousPhase := d.progressRate.phase
	d.stopProgressAnimation()
	d.refreshMetrics(update, time.Now())
	switch update.Phase {
	case "prepare":
		d.status.SetText(d.t("Préparation…", "Preparing…"))
	case "process":
		d.status.SetText(d.t("Traitement des données…", "Processing data…"))
	case "recovery":
		d.status.SetText(d.t("Création de la correction d’erreurs…", "Creating error correction data…"))
	case "verify":
		d.status.SetText(d.t("Vérification et finalisation…", "Verifying and finalizing…"))
	}
	if update.Total > 0 && dataPhase(update.Phase) {
		d.working.Stop()
		d.working.Hide()
		ratio := min(1, max(0, float64(update.Processed)/float64(update.Total)))
		d.setNativePercent(progressPercent(update))
		d.advanceProgress(ratio, previousPhase == update.Phase)
		d.progress.Show()
	} else {
		d.setNativePercent(-1)
		d.progress.Hide()
		d.working.Show()
		d.working.Start()
	}
}

func (d *desktop) openFolder(path string) {
	command := "xdg-open"
	switch runtime.GOOS {
	case "darwin":
		command = "open"
	case "windows":
		command = "explorer.exe"
	}
	go func() {
		cmd := exec.Command(command, path)
		if err := cmd.Start(); err != nil {
			fyne.Do(func() {
				d.showError(l10n.Errorf("Le dossier n’a pas pu être ouvert : %w", "Could not open the folder: %w", err))
			})
			return
		}
		// Explorer can exit with a non-zero status after handing the folder to
		// an already running process. A successful launch is enough there.
		if err := cmd.Wait(); err != nil && runtime.GOOS != "windows" {
			fyne.Do(func() {
				d.showError(l10n.Errorf("Le dossier n’a pas pu être ouvert : %w", "Could not open the folder: %w", err))
			})
		}
	}()
}

type vaultTheme struct {
	fyne.Theme
	appearance appearance
}

func (t vaultTheme) Color(name fyne.ThemeColorName, variant fyne.ThemeVariant) color.Color {
	switch t.appearance {
	case appearanceLight:
		variant = theme.VariantLight
	case appearanceDark:
		variant = theme.VariantDark
	}
	light := variant == theme.VariantLight
	switch name {
	case theme.ColorNameBackground:
		if light {
			return color.NRGBA{R: 244, G: 247, B: 252, A: 255}
		}
		return color.NRGBA{R: 11, G: 18, B: 32, A: 255}
	case theme.ColorNameInputBackground, theme.ColorNameOverlayBackground:
		if light {
			return color.White
		}
		if name == theme.ColorNameInputBackground {
			return color.NRGBA{R: 29, G: 44, B: 66, A: 255}
		}
		return color.NRGBA{R: 20, G: 31, B: 49, A: 255}
	case theme.ColorNameSeparator, theme.ColorNameInputBorder:
		if !light {
			return color.NRGBA{R: 66, G: 85, B: 111, A: 255}
		}
		return color.NRGBA{R: 207, G: 218, B: 233, A: 255}
	case theme.ColorNameForeground:
		if light {
			return color.NRGBA{R: 19, G: 32, B: 51, A: 255}
		}
		return color.NRGBA{R: 243, G: 246, B: 251, A: 255}
	case theme.ColorNamePrimary:
		if light {
			return color.NRGBA{R: 32, G: 90, B: 201, A: 255}
		}
		return color.NRGBA{R: 106, G: 167, B: 255, A: 255}
	case theme.ColorNameForegroundOnPrimary:
		if light {
			return color.White
		}
		return color.NRGBA{R: 11, G: 18, B: 32, A: 255}
	case theme.ColorNameDisabled:
		if light {
			return color.NRGBA{R: 93, G: 106, B: 123, A: 255}
		}
		return color.NRGBA{R: 141, G: 154, B: 175, A: 255}
	case theme.ColorNameDisabledButton:
		if light {
			return color.NRGBA{R: 237, G: 241, B: 247, A: 255}
		}
		return color.NRGBA{R: 39, G: 53, B: 72, A: 255}
	default:
		return t.Theme.Color(name, variant)
	}
}
