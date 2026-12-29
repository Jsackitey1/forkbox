package eval

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
)

type barDatum struct {
	Label string
	Value float64
	Unit  string
}

// GenerateCharts writes self-contained SVG charts from SuiteResult into dir.
func GenerateCharts(dir string, res *SuiteResult) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}

	// 1. Latency p50/p99 horizontal bar chart.
	var latBars []barDatum
	for _, s := range res.Latencies {
		latBars = append(latBars, barDatum{
			Label: s.Operation,
			Value: float64(s.P50.Microseconds()) / 1000.0,
			Unit:  "ms",
		})
	}
	if len(latBars) > 0 {
		svg := renderHorizontalBarSVG(
			"Operation Latency (p50, ms) — "+res.Host.Arch+" ("+res.Host.Environment+")",
			latBars, "#2563eb",
		)
		if err := os.WriteFile(filepath.Join(dir, "latencies_p50.svg"), []byte(svg), 0o644); err != nil {
			return err
		}
	}

	// 2. Parallel fork scaling chart (total wall-clock ms vs fork count).
	var forkBars []barDatum
	for _, f := range res.ForkScaling {
		forkBars = append(forkBars, barDatum{
			Label: fmt.Sprintf("%d forks (%.2f ms/fork)", f.Count, f.PerForkMS),
			Value: f.TotalMS,
			Unit:  "ms",
		})
	}
	if len(forkBars) > 0 {
		svg := renderHorizontalBarSVG(
			"Parallel Sandbox Fork Scaling (Total Wall-Clock ms)",
			forkBars, "#0d9488",
		)
		if err := os.WriteFile(filepath.Join(dir, "fork_scaling.svg"), []byte(svg), 0o644); err != nil {
			return err
		}
	}

	// 3. Trusted-path LOC breakdown chart.
	var locBars []barDatum
	for _, r := range res.Security.TrustedPathLOC {
		locBars = append(locBars, barDatum{
			Label: r.Package,
			Value: float64(r.CodeLOC),
			Unit:  "LOC",
		})
	}
	if len(locBars) > 0 {
		svg := renderHorizontalBarSVG(
			fmt.Sprintf("Forkbox Trusted-Path Code Size (Total: %d non-test Go LOC, 0 external deps)", res.Security.TotalTrustedLOC),
			locBars, "#7c3aed",
		)
		if err := os.WriteFile(filepath.Join(dir, "trusted_loc.svg"), []byte(svg), 0o644); err != nil {
			return err
		}
	}

	return nil
}

func renderHorizontalBarSVG(title string, data []barDatum, fill string) string {
	const (
		width     = 780
		leftPad   = 230
		rightPad  = 110
		topPad    = 52
		rowH      = 34
		barH      = 20
		bottomPad = 24
	)
	height := topPad + len(data)*rowH + bottomPad
	chartW := float64(width - leftPad - rightPad)

	maxVal := 0.0
	for _, d := range data {
		if d.Value > maxVal {
			maxVal = d.Value
		}
	}
	if maxVal <= 0 {
		maxVal = 1
	}

	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d">`, width, height, width, height)
	b.WriteString("\n")
	b.WriteString(`<rect width="100%" height="100%" fill="#ffffff" rx="8"/>`)
	b.WriteString("\n")
	b.WriteString(`<style>text{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;fill:#111827}.title{font-size:14px;font-weight:600}.lbl{font-size:12px;fill:#374151}.val{font-size:12px;font-weight:500;fill:#111827}</style>`)
	b.WriteString("\n")
	fmt.Fprintf(&b, `<text x="20" y="30" class="title">%s</text>`, escapeXML(title))
	b.WriteString("\n")

	for i, d := range data {
		y := topPad + i*rowH
		bw := math.Max(2, (d.Value/maxVal)*chartW)
		fmt.Fprintf(&b, `<text x="%d" y="%d" text-anchor="end" class="lbl">%s</text>`, leftPad-12, y+14, escapeXML(d.Label))
		b.WriteString("\n")
		fmt.Fprintf(&b, `<rect x="%d" y="%d" width="%.1f" height="%d" fill="%s" rx="4"/>`, leftPad, y, bw, barH, fill)
		b.WriteString("\n")
		valStr := fmt.Sprintf("%.2f %s", d.Value, d.Unit)
		if d.Unit == "LOC" {
			valStr = fmt.Sprintf("%.0f %s", d.Value, d.Unit)
		}
		fmt.Fprintf(&b, `<text x="%.1f" y="%d" class="val">%s</text>`, float64(leftPad)+bw+8, y+14, escapeXML(valStr))
		b.WriteString("\n")
	}
	b.WriteString("</svg>\n")
	return b.String()
}

func escapeXML(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;")
	return r.Replace(s)
}
