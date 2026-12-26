package vault

import (
	"context"
	"io"
	"time"
)

// Progress reports prepare, process and verify phases. Total of zero means
// there is no determinate percentage.
type Progress struct {
	Phase     string
	Processed int64
	Total     int64

	// Logical input and output sizes for the completion summary. Only use
	// after success. Input excludes a second pass for recovery generation.
	InputBytes  int64
	OutputBytes int64
}

type meter struct {
	ctx      context.Context
	report   func(Progress)
	progress Progress
	last     time.Time
}

func newMeter(ctx context.Context, report func(Progress)) *meter {
	m := &meter{ctx: ctx, report: report}
	m.progress.Phase = "prepare"
	m.emit()
	return m
}

func (m *meter) start(total int64) {
	m.progress.Phase = "process"
	m.progress.Processed = 0
	m.progress.Total = total
	m.progress.InputBytes = total
	m.emit()
}

func (m *meter) startRecovery(total int64) {
	m.progress.Phase = "recovery"
	m.progress.Processed = 0
	m.progress.Total = total
	m.emit()
}

func (m *meter) verify() {
	m.progress.Phase = "verify"
	m.emit()
}

func (m *meter) emit() {
	if m.report != nil {
		m.last = time.Now()
		m.report(m.progress)
	}
}

func (m *meter) reader(source io.Reader) io.Reader {
	return &meteredReader{ctxReader: ctxReader{ctx: m.ctx, reader: source}, meter: m}
}

type ctxReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r ctxReader) Read(buffer []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(buffer)
}

type meteredReader struct {
	ctxReader
	meter *meter
}

func (r *meteredReader) Read(buffer []byte) (int, error) {
	n, err := r.ctxReader.Read(buffer)
	r.meter.progress.Processed += int64(n)
	if n > 0 && r.meter.report != nil && time.Since(r.meter.last) >= 75*time.Millisecond {
		r.meter.emit()
	}
	return n, err
}
