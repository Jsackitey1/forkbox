package eval

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunSecurityAudit(t *testing.T) {
	sec := RunSecurityAudit("../..", true)
	if sec.DeviceCount != 4 || sec.GuestNIC || sec.ExternalDeps != 0 {
		t.Errorf("unexpected security inventory: %+v", sec)
	}
	if sec.TotalTrustedLOC <= 0 || len(sec.TrustedPathLOC) == 0 {
		t.Errorf("expected positive trusted-path LOC, got %+v", sec.TrustedPathLOC)
	}
	if len(sec.EscapeChecks) < 5 {
		t.Fatalf("expected at least 5 escape checks, got %d", len(sec.EscapeChecks))
	}
	for _, c := range sec.EscapeChecks {
		if !c.Passed {
			t.Errorf("escape check %q failed: %s", c.Name, c.Detail)
		}
	}
}

func TestRunSuiteOutputsChartsAndReport(t *testing.T) {
	dir := t.TempDir()
	outDir := filepath.Join(dir, "csv")
	chartsDir := filepath.Join(dir, "docs", "charts")
	reportPath := filepath.Join(dir, "docs", "evaluation.md")

	res, err := RunSuite(Config{
		RepoRoot:       "../..",
		OutDir:         outDir,
		ChartsDir:      chartsDir,
		ReportPath:     reportPath,
		Iterations:     5,
		ForkScales:     []int{1, 4},
		DisableSeccomp: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Latencies) == 0 || len(res.ForkScaling) != 2 || len(res.IdleCosts) != 3 {
		t.Fatalf("unexpected suite counts: lat=%d forks=%d idle=%d", len(res.Latencies), len(res.ForkScaling), len(res.IdleCosts))
	}

	for _, f := range []string{
		filepath.Join(outDir, "results.json"),
		filepath.Join(outDir, "latencies.csv"),
		filepath.Join(outDir, "fork_scaling.csv"),
		filepath.Join(outDir, "idle_costs.csv"),
		filepath.Join(chartsDir, "latencies_p50.svg"),
		filepath.Join(chartsDir, "fork_scaling.svg"),
		filepath.Join(chartsDir, "trusted_loc.svg"),
		reportPath,
	} {
		raw, err := os.ReadFile(f)
		if err != nil || len(raw) == 0 {
			t.Errorf("expected non-empty output file %s (err=%v)", f, err)
		}
	}

	md, _ := os.ReadFile(reportPath)
	for _, want := range []string{"# Forkbox Evaluation", "## Host Environment", "charts/latencies_p50.svg", "## Security Surface"} {
		if !strings.Contains(string(md), want) {
			t.Errorf("report missing %q", want)
		}
	}
}
