//go:build (!darwin && !windows) || !cgo

package main

import "fyne.io/fyne/v2"

// Other desktops keep the in-window progress indicator.
func setWindowProgress(fyne.Window, int) {}
