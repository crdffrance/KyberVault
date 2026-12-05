package main

import (
	_ "embed"
	"net/url"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

//go:embed assets/logo.png
var logoImage []byte

var brandLogo = fyne.NewStaticResource("kybervault.png", logoImage)

type workspaceChrome struct {
	intro        fyne.CanvasObject
	landingSpace [2]fyne.CanvasObject
	file         *widget.Button
	folder       *widget.Button
	clear        *widget.Button
	inputError   *widget.RichText
	viewport     *container.Scroll
	operationUI  *fyne.Container
}

func newWorkspaceChrome(d *desktop) *workspaceChrome {
	c := &workspaceChrome{}
	c.file = widget.NewButtonWithIcon(d.t("Choisir un fichier", "Choose a file"), theme.FileIcon(), d.chooseFile)
	c.folder = widget.NewButtonWithIcon(d.t("Ajouter un dossier", "Add a folder"), theme.FolderIcon(), d.chooseFolder)
	c.clear = widget.NewButton(d.t("Tout retirer", "Clear all"), d.clearSelection)
	c.clear.Importance = widget.LowImportance
	c.inputError = widget.NewRichText(&widget.TextSegment{
		Style: widget.RichTextStyle{ColorName: theme.ColorNameError},
	})
	c.inputError.Wrapping = fyne.TextWrapWord
	c.inputError.Hide()

	icon := widget.NewIcon(theme.FolderOpenIcon())
	title := workspaceHeading(d.t("Déposez des fichiers, dossiers ou coffres", "Drop files, folders or encrypted archives"))
	title.Alignment = fyne.TextAlignCenter
	archiveHint := widget.NewLabel(d.t("Un seul coffre pour tous les éléments sélectionnés.", "One vault for all selected items."))
	archiveHint.Alignment = fyne.TextAlignCenter
	c.intro = workspaceInset(15, 5, 6, 6, container.NewVBox(
		container.NewCenter(container.NewGridWrap(fyne.NewSize(46, 46), icon)),
		title,
		archiveHint,
	))
	inputs := container.NewVBox(
		c.intro,
		container.NewCenter(container.NewHBox(c.file, c.folder, c.clear)),
		d.encrypt.selection,
		d.restore.selection,
		c.inputError,
	)
	sourcePanel := vaultCard("", workspaceInset(12, 12, 12, 12, inputs))
	c.operationUI = container.NewVBox(d.encrypt.content, d.restore.content)
	c.landingSpace = [2]fyne.CanvasObject{layout.NewSpacer(), layout.NewSpacer()}
	main := container.NewVBox(c.landingSpace[0], sourcePanel, c.operationUI, c.landingSpace[1])
	c.viewport = container.NewVScroll(workspaceInset(12, 12, 22, 22, main))

	footer := container.NewVBox(d.statusBox, d.encrypt.action, d.restore.action)
	root := container.NewBorder(brandHeader(d), workspaceInset(0, 8, 22, 22, footer), nil, nil, c.viewport)
	d.window.SetContent(root)
	return c
}

func (c *workspaceChrome) update(d *desktop) {
	restoring := d.restore.archive != ""
	encrypting := !restoring && len(d.encrypt.sources) != 0
	active := encrypting || restoring
	setVisible(c.intro, !active)
	for _, spacer := range c.landingSpace {
		setVisible(spacer, !active)
	}
	setVisible(c.clear, encrypting && len(d.encrypt.sources) > 1)
	setVisible(c.folder, !restoring)
	setVisible(c.operationUI, active)
	setVisible(d.encrypt.selection, encrypting)
	setVisible(d.encrypt.content, encrypting)
	setVisible(d.encrypt.action, encrypting)
	setVisible(d.restore.selection, restoring)
	setVisible(d.restore.content, restoring)
	setVisible(d.restore.action, restoring)
	setEnabled(d.job == nil, c.file, c.folder, c.clear)
	if !active {
		c.file.Importance = widget.HighImportance
	} else {
		c.file.Importance = widget.MediumImportance
	}
	c.file.Refresh()
}

func (c *workspaceChrome) showSelectionError(text string) {
	if text == "" {
		c.inputError.Hide()
		return
	}
	message := c.inputError.Segments[0].(*widget.TextSegment)
	message.Text = text
	c.inputError.Refresh()
	c.inputError.Show()
	c.viewport.ScrollToTop()
}

func brandHeader(d *desktop) fyne.CanvasObject {
	logo := canvas.NewImageFromResource(brandLogo)
	logo.FillMode = canvas.ImageFillContain
	logo.SetMinSize(fyne.NewSize(44, 44))
	crdf := widget.NewRichText(&widget.TextSegment{
		Text: "CRDF", Style: widget.RichTextStyle{
			SizeName: theme.SizeNameHeadingText, TextStyle: fyne.TextStyle{Bold: true}, ColorName: theme.ColorNamePrimary,
		},
	})
	name := widget.NewRichText(&widget.TextSegment{
		Text: "KyberVault", Style: widget.RichTextStyle{
			SizeName: theme.SizeNameHeadingText, TextStyle: fyne.TextStyle{Bold: true},
		},
	})
	brand := container.NewHBox(logo, workspaceInset(0, 0, 6, 0, container.NewHBox(crdf, name)))
	website := widget.NewHyperlink("www.crdf.fr", &url.URL{Scheme: "https", Host: "www.crdf.fr", Path: "/"})
	version := widget.NewRichText(&widget.TextSegment{
		Text: displayVersion(Version), Style: widget.RichTextStyle{
			TextStyle: fyne.TextStyle{Bold: true}, ColorName: theme.ColorNameDisabled,
		},
	})
	updates := widget.NewButton(d.t("Mises à jour", "Updates"), func() { d.checkUpdates(true) })
	settings := widget.NewButtonWithIcon(d.t("Réglages", "Settings"), theme.SettingsIcon(), d.showSettingsDialog)
	about := widget.NewButton(d.t("À propos", "About"), d.showAbout)
	settings.Importance = widget.LowImportance
	about.Importance = widget.LowImportance
	controls := container.NewHBox(updates, settings, about)
	meta := container.NewHBox(version, website)
	row := container.NewBorder(nil, nil, brand, controls, container.NewCenter(meta))
	return container.NewVBox(workspaceInset(8, 8, 20, 20, row), widget.NewSeparator())
}

func displayVersion(version string) string {
	if strings.HasPrefix(version, "main-") && len(version) > len("main-")+12 {
		return version[:len("main-")+12]
	}
	return version
}

func operationStatus(d *desktop) *fyne.Container {
	row := container.NewBorder(nil, nil, nil, container.NewHBox(d.cancel, d.reveal), d.status)
	return container.NewVBox(row, d.progress, d.working, d.metrics)
}

func workspaceHeading(title string) *widget.Label {
	return widget.NewLabelWithStyle(title, fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
}

func workspaceInset(top, bottom, left, right float32, object fyne.CanvasObject) *fyne.Container {
	return container.New(layout.NewCustomPaddedLayout(top, bottom, left, right), object)
}
