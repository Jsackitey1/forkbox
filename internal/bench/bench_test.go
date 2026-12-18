package bench

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestSummarizePercentiles(t *testing.T) {
	var samples []Sample
	for i := 1; i <= 20; i++ {
		samples = append(samples, Sample{Operation: "op", Duration: time.Duration(i) * time.Millisecond})
	}
	s, err := Summarize(samples)
	if err != nil {
		t.Fatal(err)
	}
	if s.N != 20 || s.Min != time.Millisecond || s.Max != 20*time.Millisecond {
		t.Fatalf("bad extremes: %+v", s)
	}
	if s.P50 != 10*time.Millisecond || s.P95 != 19*time.Millisecond {
		t.Fatalf("bad percentiles: p50=%v p95=%v", s.P50, s.P95)
	}
}

func TestTimeRejectsNonPositiveN(t *testing.T) {
	if _, err := Time("op", 0, func() error { return nil }); err == nil {
		t.Fatal("expected error for n=0")
	}
}

func TestWriteCSV(t *testing.T) {
	var buf bytes.Buffer
	err := WriteCSV(&buf, []Summary{{Operation: "exec-true", N: 3, Min: time.Millisecond, P50: 2 * time.Millisecond, P95: 3 * time.Millisecond, Max: 3 * time.Millisecond, Mean: 2 * time.Millisecond}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "exec-true,3,1000,2000,3000,3000,2000") {
		t.Fatalf("unexpected csv:\n%s", buf.String())
	}
}
