// Package bench is Forkbox's measurement harness. Every later stage
// (container, microVM, snapshot/fork) reports through it, so numbers
// stay comparable across runc, gVisor, Firecracker, and Forkbox itself.
package bench

import (
	"encoding/csv"
	"fmt"
	"io"
	"sort"
	"strconv"
	"time"
)

// Sample is one timed operation.
type Sample struct {
	Operation string
	Duration  time.Duration
}

// Summary aggregates samples for one operation.
type Summary struct {
	Operation string
	N         int
	Min       time.Duration
	P50       time.Duration
	P95       time.Duration
	P99       time.Duration
	Max       time.Duration
	Mean      time.Duration
}

// Time runs fn n times and returns one Sample per run. fn errors abort
// the run: a benchmark that silently skips failures lies about latency.
func Time(operation string, n int, fn func() error) ([]Sample, error) {
	if n <= 0 {
		return nil, fmt.Errorf("bench: n must be positive, got %d", n)
	}
	samples := make([]Sample, 0, n)
	for i := 0; i < n; i++ {
		start := time.Now()
		if err := fn(); err != nil {
			return samples, fmt.Errorf("bench: %s run %d: %w", operation, i, err)
		}
		samples = append(samples, Sample{Operation: operation, Duration: time.Since(start)})
	}
	return samples, nil
}

// Summarize computes min/p50/p95/max/mean. Percentiles use the
// nearest-rank method so p95 of 20 samples is the 19th smallest.
func Summarize(samples []Sample) (Summary, error) {
	if len(samples) == 0 {
		return Summary{}, fmt.Errorf("bench: no samples")
	}
	ds := make([]time.Duration, len(samples))
	var total time.Duration
	for i, s := range samples {
		ds[i] = s.Duration
		total += s.Duration
	}
	sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
	rank := func(p float64) time.Duration {
		idx := int(p*float64(len(ds)) + 0.999999) // ceil
		if idx < 1 {
			idx = 1
		}
		if idx > len(ds) {
			idx = len(ds)
		}
		return ds[idx-1]
	}
	return Summary{
		Operation: samples[0].Operation,
		N:         len(ds),
		Min:       ds[0],
		P50:       rank(0.50),
		P95:       rank(0.95),
		P99:       rank(0.99),
		Max:       ds[len(ds)-1],
		Mean:      total / time.Duration(len(ds)),
	}, nil
}

// WriteCSV writes summaries as CSV with durations in microseconds,
// the unit cold-start numbers are usually quoted in.
func WriteCSV(w io.Writer, summaries []Summary) error {
	cw := csv.NewWriter(w)
	if err := cw.Write([]string{"operation", "n", "min_us", "p50_us", "p95_us", "max_us", "mean_us"}); err != nil {
		return err
	}
	us := func(d time.Duration) string { return strconv.FormatInt(d.Microseconds(), 10) }
	for _, s := range summaries {
		row := []string{s.Operation, strconv.Itoa(s.N), us(s.Min), us(s.P50), us(s.P95), us(s.Max), us(s.Mean)}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}
