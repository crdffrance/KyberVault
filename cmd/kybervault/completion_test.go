package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/test"
	"github.com/crdffrance/KyberVault/internal/vault"
)

func TestCompletionSummaryAndNotification(t *testing.T) {
	app := test.NewApp()
	t.Cleanup(app.Quit)
	prefs := app.Preferences()
	prefs.SetString(languagePreference, "en")
	d := newDesktop(app.NewWindow("KyberVault"), prefs)
	var notifications []fyne.Notification
	d.sendNotification = func(n *fyne.Notification) { notifications = append(notifications, *n) }
	end := vault.Progress{Phase: "verify", InputBytes: 4 << 20, OutputBytes: 1 << 20}
	d.start(encryptJob, "working", func(_ context.Context, emit func(vault.Progress)) error {
		emit(vault.Progress{Phase: "process", Total: 4 << 20, Processed: 2 << 20})
		emit(end)
		return nil
	}, nil, "Created secret.pdf", "", nil)
	select {
	case <-d.operationDone:
	case <-time.After(5 * time.Second):
		t.Fatal("job did not finish")
	}
	if !d.metrics.Visible() || !strings.Contains(d.metrics.Text, "Vault 1.0 MiB") || !strings.Contains(d.metrics.Text, "75.0 %") ||
		d.progress.Visible() || d.job != nil {
		t.Fatalf("unexpected summary state: %q", d.metrics.Text)
	}
	// The simulated operation can finish in one clock tick on Windows.
	// Use a known elapsed time for rates and exercise both timing cases.
	if summary := d.completionSummary(encryptJob, end, 2*time.Second); !strings.Contains(summary, "2.0 MiB/s average") {
		t.Fatalf("wrong average: %s", summary)
	}
	if summary := d.completionSummary(encryptJob, end, 0); strings.Contains(summary, "/s") {
		t.Fatalf("zero time must omit throughput: %s", summary)
	}
	d.notifyCompletion(restoreJob, errors.New("secret.pdf and private contents"))
	d.notifyCompletion(signJob, nil)
	d.notifyCompletion(restoreJob, context.Canceled)
	if len(notifications) != 2 || notifications[0].Content != "Encryption complete." ||
		notifications[1].Content != "Operation failed. See KyberVault for details." {
		t.Fatalf("notifications leaked details or missing: %+v", notifications)
	}
	d.language = french
	if summary := d.completionSummary(restoreJob, end, 2*time.Second); !strings.Contains(summary, "2,0 Mio/s") ||
		!strings.Contains(summary, "Restauré 1,0 Mio") || strings.Contains(summary, "Gain") {
		t.Fatalf("bad restoration summary: %s", summary)
	}
	if summary := d.completionSummary(encryptJob, vault.Progress{}, 0); strings.Contains(summary, "Gain") || strings.Contains(summary, "/s") {
		t.Fatalf("empty inputs have no savings or rate: %s", summary)
	}
	d.notifyCompletion(restoreJob, nil)
	if len(notifications) != 3 || notifications[2].Content != "Déchiffrement terminé." {
		t.Fatal("missing translated notification")
	}
}

func TestNotificationSettingsAndShortcuts(t *testing.T) {
	app := test.NewApp()
	t.Cleanup(app.Quit)
	d := newDesktop(app.NewWindow("KyberVault"), app.Preferences())
	form := d.newSettingsForm()
	if !form.notifications.Checked {
		t.Fatal("missing default notification setting")
	}
	form.notifications.SetChecked(false)
	form.save(d)
	if d.newSettingsForm().notifications.Checked {
		t.Fatal("disabled preference lost")
	}
	d.sendNotification = func(*fyne.Notification) { t.Error("disabled notification sent") }
	d.notifyCompletion(encryptJob, nil)
	d.notifyCompletion(restoreJob, errors.New("failure"))
	menu := d.mainMenu()
	for _, check := range []struct {
		item *fyne.MenuItem
		key  fyne.KeyName
		mod  fyne.KeyModifier
	}{
		{menu.Items[0].Items[0], fyne.KeyO, fyne.KeyModifierShortcutDefault},
		{menu.Items[0].Items[1], fyne.KeyO, fyne.KeyModifierShortcutDefault | fyne.KeyModifierShift},
		{menu.Items[3].Items[0], fyne.KeyComma, fyne.KeyModifierShortcutDefault},
	} {
		key, ok := check.item.Shortcut.(fyne.KeyboardShortcut)
		if !ok || key.Key() != check.key || key.Mod() != check.mod {
			t.Errorf("wrong shortcut for %s", check.item.Label)
		}
	}
}

func TestNativeProgressTracksPhaseBoundaries(t *testing.T) {
	app := test.NewApp()
	t.Cleanup(app.Quit)
	d := newDesktop(app.NewWindow("KyberVault"), app.Preferences())
	d.job = &operation{nativePercent: -1}
	for _, frame := range []struct {
		phase       string
		done, total int64
		want        int
	}{
		{"prepare", 0, 0, -1}, {"process", 999, 1000, 99}, {"process", 22, 40, 55}, {"recovery", 1, 100, 1}, {"verify", 100, 100, -1},
	} {
		d.displayProgress(vault.Progress{Phase: frame.phase, Processed: frame.done, Total: frame.total})
		if d.job.nativePercent != frame.want || d.progress.Visible() != (frame.want >= 0) {
			t.Fatalf("bad state for %q: %d", frame.phase, d.job.nativePercent)
		}
	}
	d.working.Stop()
}
