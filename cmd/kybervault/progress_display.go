package main

import (
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/crdffrance/KyberVault/internal/vault"
)

type progressTracker struct {
	phase        string
	lastProgress vault.Progress
	lastSample   time.Time
	lastAdvance  time.Time
	sampleBytes  int64
	rate         float64
}

type progressEstimate struct {
	rate      float64
	remaining time.Duration
}

func dataPhase(phase string) bool { return phase == "process" || phase == "recovery" }

func (p *progressTracker) observe(progress vault.Progress, now time.Time) progressEstimate {
	if !dataPhase(progress.Phase) {
		p.phase = progress.Phase
		p.lastProgress = progress
		return progressEstimate{}
	}
	if p.phase != progress.Phase || progress.Processed < p.lastProgress.Processed || progress.Total != p.lastProgress.Total {
		p.lastSample = now
		p.lastAdvance = now
		p.sampleBytes = progress.Processed
		p.rate = 0
	}
	p.phase = progress.Phase
	p.lastProgress = progress
	if elapsed := now.Sub(p.lastSample); elapsed >= 350*time.Millisecond {
		advanced := progress.Processed - p.sampleBytes
		if advanced > 0 {
			instant := float64(advanced) / elapsed.Seconds()
			if p.rate == 0 {
				p.rate = instant
			} else {
				p.rate = 0.35*instant + 0.65*p.rate
			}
			p.lastAdvance = now
		}
		p.lastSample = now
		p.sampleBytes = progress.Processed
	}
	if now.Sub(p.lastAdvance) >= 3*time.Second {
		p.rate = 0
	}
	estimate := progressEstimate{rate: p.rate}
	if p.rate > 0 && progress.Total > progress.Processed {
		seconds := float64(progress.Total-progress.Processed) / p.rate
		if seconds > 0 && seconds <= float64((7*24*time.Hour)/time.Second) && !math.IsNaN(seconds) {
			estimate.remaining = time.Duration(math.Ceil(seconds)) * time.Second
		}
	}
	return estimate
}

func progressPercent(p vault.Progress) int {
	if p.Total <= 0 || p.Processed <= 0 {
		return 0
	}
	if p.Processed >= p.Total {
		return 100
	}
	return min(99, int(100*float64(p.Processed)/float64(p.Total)))
}

func (d *desktop) refreshMetrics(progress vault.Progress, now time.Time) {
	estimate := d.progressRate.observe(progress, now)
	if !dataPhase(progress.Phase) || progress.Total <= 0 && progress.Processed <= 0 {
		d.metrics.Hide()
		return
	}
	parts := make([]string, 0, 4)
	if progress.Total > 0 {
		parts = append(parts, fmt.Sprintf("%d %%", progressPercent(progress)))
		parts = append(parts, d.dataSize(progress.Processed)+" / "+d.dataSize(progress.Total))
	} else {
		parts = append(parts, d.dataSize(progress.Processed))
	}
	if estimate.rate > 0 {
		parts = append(parts, d.dataSizeFloat(estimate.rate)+"/s")
	}
	if estimate.remaining > 0 {
		parts = append(parts, d.t("Temps restant : ~", "Time left: ~")+formatTimeLeft(estimate.remaining))
	} else if progress.Total > progress.Processed {
		parts = append(parts, d.t("Temps restant : calcul…", "Time left: calculating…"))
	}
	d.metrics.SetText(strings.Join(parts, "  ·  "))
	d.metrics.Show()
}

func (d *desktop) dataSize(bytes int64) string {
	return d.dataSizeFloat(float64(max(0, bytes)))
}

func (d *desktop) dataSizeFloat(bytes float64) string {
	units := []string{"B", "KiB", "MiB", "GiB", "TiB"}
	if d.language == french {
		units = []string{"o", "Kio", "Mio", "Gio", "Tio"}
	}
	i := 0
	for bytes >= 1024 && i < len(units)-1 {
		bytes /= 1024
		i++
	}
	format := "%.1f %s"
	if i == 0 && bytes >= 10 {
		format = "%.0f %s"
	}
	value := fmt.Sprintf(format, bytes, units[i])
	if d.language == french {
		value = strings.Replace(value, ".", ",", 1)
	}
	return value
}

func formatTimeLeft(duration time.Duration) string {
	seconds := int(duration / time.Second)
	if seconds < 60 {
		return fmt.Sprintf("%d s", seconds)
	}
	if seconds < 3600 {
		return fmt.Sprintf("%d min %02d s", seconds/60, seconds%60)
	}
	return fmt.Sprintf("%d h %02d min", seconds/3600, seconds%3600/60)
}
