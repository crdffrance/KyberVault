package main

import (
	"strings"
	"testing"
	"time"

	"github.com/crdffrance/KyberVault/internal/vault"
)

func TestProgressTrackerSpeedAndTimeLeft(t *testing.T) {
	const mib = 1 << 20
	start := time.Unix(0, 0)
	var tracker progressTracker
	tracker.observe(vault.Progress{Phase: "process", Total: 4 * mib}, start)
	got := tracker.observe(vault.Progress{Phase: "process", Processed: mib, Total: 4 * mib}, start.Add(time.Second))
	if got.rate != mib || got.remaining != 3*time.Second {
		t.Fatalf("first estimate = %+v; want 1 MiB/s and 3 s", got)
	}
	got = tracker.observe(vault.Progress{Phase: "process", Processed: 2 * mib, Total: 4 * mib}, start.Add(2*time.Second))
	if got.rate != mib || got.remaining != 2*time.Second {
		t.Fatalf("second estimate = %+v; want 1 MiB/s and 2 s", got)
	}
	got = tracker.observe(vault.Progress{Phase: "process", Processed: 2 * mib, Total: 4 * mib}, start.Add(6*time.Second))
	if got.rate != 0 || got.remaining != 0 {
		t.Fatalf("stalled transfer retained a misleading estimate: %+v", got)
	}
	got = tracker.observe(vault.Progress{Phase: "verify", Processed: 2 * mib, Total: 4 * mib}, start.Add(7*time.Second))
	if got.rate != 0 || got.remaining != 0 {
		t.Fatalf("verification retained a data-phase estimate: %+v", got)
	}
	tracker.observe(vault.Progress{Phase: "recovery", Total: 4 * mib}, start.Add(8*time.Second))
	got = tracker.observe(vault.Progress{Phase: "recovery", Processed: mib, Total: 4 * mib}, start.Add(9*time.Second))
	if got.rate != mib || got.remaining != 3*time.Second {
		t.Fatalf("recovery estimate = %+v; want 1 MiB/s and 3 s", got)
	}
}

func TestProgressTrackerUnknownTotalAndLocalizedDisplay(t *testing.T) {
	start := time.Unix(0, 0)
	var tracker progressTracker
	tracker.observe(vault.Progress{Phase: "process"}, start)
	got := tracker.observe(vault.Progress{Phase: "process", Processed: 1024}, start.Add(time.Second))
	if got.rate != 1024 || got.remaining != 0 {
		t.Fatalf("unknown total estimate = %+v", got)
	}
	fr := &desktop{language: french}
	en := &desktop{language: english}
	if !strings.Contains(fr.dataSize(1536), "1,5 Kio") || !strings.Contains(en.dataSize(1536), "1.5 KiB") {
		t.Fatal("binary sizes do not follow the selected language")
	}
}
