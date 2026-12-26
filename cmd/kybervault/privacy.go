package main

import (
	"hash/maphash"
	"time"

	"fyne.io/fyne/v2"
)

// secretClipboard is accessed on the Fyne thread. Keep only a per-copy
// fingerprint for text comparison, not another reference to the passphrase.
type secretClipboard struct {
	timer *time.Timer
	seed  maphash.Seed
	tag   uint64
}

func (d *desktop) clipboardNotice() string {
	return d.t("Presse-papiers effacé après 30 s si la phrase est inchangée. L’historique peut la conserver.",
		"The clipboard is cleared after 30 seconds if unchanged. History may keep the passphrase.")
}

func (d *desktop) copySecret(value string) {
	if value == "" {
		return
	}
	d.copy(value)
	d.clipboardGuard.arm(value, fyne.Do)
}

func (g *secretClipboard) arm(value string, post func(func())) {
	seed := maphash.MakeSeed()
	g.seed = seed
	g.tag = maphash.String(seed, value)
	g.timer = time.AfterFunc(30*time.Second, func() {
		post(func() {
			// A repeated copy gets a full 30 seconds even if the previous
			// callback was already queued on the UI thread.
			if g.seed == seed {
				g.clear()
			}
		})
	})
}

func (g *secretClipboard) cancel() {
	if g.timer != nil {
		g.timer.Stop()
		*g = secretClipboard{}
	}
}

func (g *secretClipboard) clear() {
	if g.timer == nil {
		return
	}
	cb := fyne.CurrentApp().Clipboard()
	if maphash.String(g.seed, cb.Content()) == g.tag {
		cb.SetContent("")
	}
	g.cancel()
}
