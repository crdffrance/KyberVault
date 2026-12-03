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
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	fynedesktop "fyne.io/fyne/v2/driver/desktop"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
	"github.com/crdffrance/KyberVault/internal/vault"
)

var Version = "dev"

func main() {
	version := flag.Bool("version", false, "afficher la version")
	smokeTest := flag.Bool("smoke-test", false, "vérifier le démarrage de l’interface")
	flag.Parse()
	if *version {
		fmt.Printf("KyberVault %s\n", Version)
		return
	}

	appID := "fr.crdf.kybervault"
	if *smokeTest {
		appID = "" // Skip creating the application's persistent Fyne storage.
		deadline := time.AfterFunc(15*time.Second, func() {
			fmt.Fprintln(os.Stderr, "Délai de démarrage de l’interface dépassé.")
			os.Exit(1)
		})
		defer deadline.Stop()
	}
	a := app.NewWithID(appID)
	a.Settings().SetTheme(vaultTheme{Theme: theme.DefaultTheme()})
	w := a.NewWindow("KyberVault")
	newDesktop(w)
	w.Resize(fyne.NewSize(760, 690))
	started := false
	if *smokeTest {
		a.Lifecycle().SetOnStarted(func() {
			started = true
			time.AfterFunc(500*time.Millisecond, func() { fyne.Do(w.Close) })
		})
	}
	w.ShowAndRun()
	if *smokeTest && !started {
		fmt.Fprintln(os.Stderr, "L’interface n’a pas démarré.")
		os.Exit(1)
	}
}

type desktop struct {
	window        fyne.Window
	tabs          *container.AppTabs
	encrypt       *encryptView
	restore       *restoreView
	statusBox     *fyne.Container
	status        *widget.Label
	progress      *widget.ProgressBar
	working       *widget.ProgressBarInfinite
	cancel        *widget.Button
	reveal        *widget.Button
	job           *operation
	closeAfterJob bool
}

type operation struct {
	cancel context.CancelFunc
}

func newDesktop(w fyne.Window) *desktop {
	d := &desktop{window: w}
	d.status = wrappingLabel("")
	d.progress = widget.NewProgressBar()
	d.working = widget.NewProgressBarInfinite()
	d.working.Stop()
	d.cancel = widget.NewButton("Annuler", d.cancelOperation)
	d.reveal = widget.NewButtonWithIcon("Ouvrir le dossier", theme.FolderOpenIcon(), nil)
	d.statusBox = container.NewVBox(d.status, d.progress, d.working, container.NewHBox(d.cancel, d.reveal))
	d.statusBox.Hide()

	d.encrypt = newEncryptView(d)
	d.restore = newRestoreView(d)
	d.tabs = container.NewAppTabs(
		container.NewTabItem("Chiffrer", d.encrypt.content),
		container.NewTabItem("Déchiffrer", d.restore.content),
	)
	w.SetContent(container.NewBorder(nil, container.NewPadded(d.statusBox), nil, nil, d.tabs))
	w.SetMainMenu(d.mainMenu())
	w.SetOnDropped(d.onDrop)
	w.SetCloseIntercept(func() {
		if d.job == nil {
			w.Close()
			return
		}
		dialog.ShowConfirm("Opération en cours", "Annuler l’opération et quitter après le nettoyage des fichiers temporaires ?", func(ok bool) {
			if ok && d.job != nil {
				d.closeAfterJob = true
				d.cancelOperation()
			}
		}, w)
	})
	return d
}

func (d *desktop) mainMenu() *fyne.MainMenu {
	file := fyne.NewMenu(
		"Fichier",
		fyne.NewMenuItem("Ajouter un fichier", func() {
			d.tabs.SelectIndex(0)
			d.encrypt.addFile()
		}),
		fyne.NewMenuItem("Ajouter un dossier", func() {
			d.tabs.SelectIndex(0)
			d.encrypt.addFolder()
		}),
		openArchiveMenu(d),
	)
	keys := fyne.NewMenu("Clés", fyne.NewMenuItem("Créer une clé post-quantique…", d.showKeyDialog))
	return fyne.NewMainMenu(file, keys)
}

func openArchiveMenu(d *desktop) *fyne.MenuItem {
	item := fyne.NewMenuItem("Ouvrir un coffre…", func() {
		d.tabs.SelectIndex(1)
		d.restore.chooseArchive()
	})
	item.Shortcut = &fynedesktop.CustomShortcut{
		KeyName:  fyne.KeyO,
		Modifier: fyne.KeyModifierShortcutDefault,
	}
	return item
}

func (d *desktop) onDrop(_ fyne.Position, uris []fyne.URI) {
	if d.job != nil || len(uris) == 0 {
		return
	}
	paths := make([]string, 0, len(uris))
	for _, uri := range uris {
		path, err := localPath(uri)
		if err != nil {
			d.showError(err)
			return
		}
		paths = append(paths, path)
	}
	if d.tabs.SelectedIndex() == 1 {
		if len(paths) != 1 {
			d.showError(errors.New("Déposez un seul coffre à restaurer."))
			return
		}
		d.restore.setArchive(paths[0])
		return
	}
	d.encrypt.addSources(paths)
}

func (d *desktop) showError(err error) {
	dialog.ShowCustom("Opération impossible", "Fermer", wrappingLabel(err.Error()), d.window)
}

func (d *desktop) start(
	message string,
	run func(context.Context, func(vault.Progress)) error,
	onSuccess func(),
	successMessage, folder string,
) {
	if d.job != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	job := &operation{cancel: cancel}
	d.job = job
	d.status.SetText(message)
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

	go func() {
		var lastPhase string
		var lastUpdate time.Time
		err := run(ctx, func(update vault.Progress) {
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
		fyne.Do(func() {
			cancel()
			d.job = nil
			d.working.Stop()
			d.working.Hide()
			d.progress.Hide()
			d.cancel.Hide()

			if d.closeAfterJob {
				d.window.Close()
				return
			}
			if err == nil {
				d.status.SetText(successMessage)
				if folder != "" {
					d.reveal.OnTapped = func() { d.openFolder(folder) }
					d.reveal.Show()
				}
				if onSuccess != nil {
					onSuccess()
				}
			} else if errors.Is(err, context.Canceled) {
				d.status.SetText("Opération annulée. Vous pouvez reprendre avec la même sélection.")
			} else {
				d.status.SetText("Échec de l’opération. Vous pouvez corriger les paramètres puis réessayer.")
				d.showError(err)
			}
			d.encrypt.refresh()
			d.restore.refresh()
		})
	}()
}

func (d *desktop) cancelOperation() {
	if d.job == nil {
		return
	}
	d.job.cancel()
	d.cancel.Disable()
	d.status.SetText("Annulation en cours…")
}

func (d *desktop) displayProgress(update vault.Progress) {
	switch update.Phase {
	case "prepare":
		d.status.SetText("Préparation…")
	case "process":
		d.status.SetText("Traitement des données…")
	case "verify":
		d.status.SetText("Vérification et finalisation…")
	}
	if update.Total > 0 && update.Phase == "process" {
		d.working.Stop()
		d.working.Hide()
		d.progress.SetValue(min(1, max(0, float64(update.Processed)/float64(update.Total))))
		d.progress.Show()
	} else {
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
				d.showError(fmt.Errorf("Le dossier n’a pas pu être ouvert : %w", err))
			})
			return
		}
		// Explorer can exit with a non-zero status after handing the folder to
		// an already running process. A successful launch is enough there.
		if err := cmd.Wait(); err != nil && runtime.GOOS != "windows" {
			fyne.Do(func() {
				d.showError(fmt.Errorf("Le dossier n’a pas pu être ouvert : %w", err))
			})
		}
	}()
}

type vaultTheme struct {
	fyne.Theme
}

func (t vaultTheme) Color(name fyne.ThemeColorName, variant fyne.ThemeVariant) color.Color {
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
		return color.NRGBA{R: 20, G: 31, B: 49, A: 255}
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
