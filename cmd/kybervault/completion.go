package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"github.com/crdffrance/KyberVault/internal/vault"
)

type jobKind string

const (
	encryptJob    jobKind = "encrypt"
	restoreJob    jobKind = "restore"
	signJob       jobKind = "sign"
	signingKeyJob jobKind = "signing-key"
	keyfileJob    jobKind = "keyfile"
	identityJob   jobKind = "identity"
	otherJob      jobKind = "other"
)

func (kind jobKind) isVault() bool {
	return kind == encryptJob || kind == restoreJob
}

func notificationsEnabled(prefs fyne.Preferences) bool {
	return prefs == nil || prefs.BoolWithFallback(notificationPreference, true)
}

func (d *desktop) notifyCompletion(kind jobKind, err error) {
	if !kind.isVault() || errors.Is(err, context.Canceled) || !notificationsEnabled(d.preferences) {
		return
	}
	// The message may appear on a locked screen. Never include a path,
	// an error message, credentials, or any of the user's chosen labels.
	body := d.t("Chiffrement terminé.", "Encryption complete.")
	if kind == restoreJob {
		body = d.t("Déchiffrement terminé.", "Decryption complete.")
	}
	if err != nil {
		body = d.t("Échec de l’opération. Consultez KyberVault.", "Operation failed. See KyberVault for details.")
	}
	d.sendNotification(fyne.NewNotification("CRDF KyberVault", body))
}

func (d *desktop) completionSummary(kind jobKind, p vault.Progress, elapsed time.Duration) string {
	duration := formatTimeLeft(elapsed)
	if elapsed < time.Second {
		duration = "< 1 s"
	}
	parts := []string{d.t("Durée ", "Time ") + duration}
	if p.InputBytes > 0 && elapsed > 0 {
		parts = append(parts, d.dataSizeFloat(float64(p.InputBytes)/elapsed.Seconds())+d.t("/s en moyenne", "/s average"))
	}
	if kind == restoreJob {
		parts = append(parts, d.t("Restauré ", "Restored ")+d.dataSize(p.OutputBytes))
	} else {
		parts = append(parts, d.t("Coffre ", "Vault ")+d.dataSize(p.OutputBytes))
		// Net savings include archive, encryption, padding and repair data.
		if p.InputBytes > p.OutputBytes {
			gain := 100 * float64(p.InputBytes-p.OutputBytes) / float64(p.InputBytes)
			if gain >= 0.1 {
				text := fmt.Sprintf("%.1f", gain)
				if d.language == french {
					text = strings.Replace(text, ".", ",", 1)
				}
				parts = append(parts, d.t("Gain net ", "Net savings ")+text+" %")
			}
		}
	}
	return strings.Join(parts, "  ·  ")
}

func (d *desktop) stopProgressAnimation() {
	if d.progressAnimation != nil {
		d.progressAnimation.Stop()
		d.progressAnimation = nil
	}
}

func (d *desktop) advanceProgress(target float64, samePhase bool) {
	from := d.progress.Value
	if !samePhase || target <= from || !fyne.CurrentApp().Settings().ShowAnimations() {
		d.progress.SetValue(target)
		return
	}
	// Interpolate only between confirmed readings, never extrapolate.
	var animation *fyne.Animation
	animation = fyne.NewAnimation(85*time.Millisecond, func(t float32) {
		if d.progressAnimation == animation {
			d.progress.SetValue(from + (target-from)*float64(t))
		}
	})
	animation.Curve = fyne.AnimationLinear
	d.progressAnimation = animation
	animation.Start()
}

// A negative value removes the native indicator. Keep the system bar in
// sync at whole-percentage granularity, including the recovery phase.
func (d *desktop) setNativePercent(percent int) {
	if d.job == nil || d.job.nativePercent == percent {
		return
	}
	d.job.nativePercent = percent
	setWindowProgress(d.window, percent)
}
