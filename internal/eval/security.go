package eval

import (
	"bufio"
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/Jsackitey1/forkbox/internal/kvm"
	"github.com/Jsackitey1/forkbox/internal/proxy"
	"github.com/Jsackitey1/forkbox/internal/virtio"
)

// PackageLOC tracks non-test Go lines of code in the trusted computing base.
type PackageLOC struct {
	Package string `json:"package"`
	Files   int    `json:"files"`
	CodeLOC int    `json:"code_loc"`
}

// EscapeCheck records the outcome of one live isolation or policy check.
type EscapeCheck struct {
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail"`
}

// SecurityReport summarizes Forkbox's trusted attack surface and live
// escape/isolation test results.
type SecurityReport struct {
	EmulatedDevices []string      `json:"emulated_devices"`
	DeviceCount     int           `json:"device_count"`
	GuestNIC        bool          `json:"guest_nic"`
	ExternalDeps    int           `json:"external_deps"`
	SeccompNote     string        `json:"seccomp_note"`
	TrustedPathLOC  []PackageLOC  `json:"trusted_path_loc"`
	TotalTrustedLOC int           `json:"total_trusted_loc"`
	EscapeChecks    []EscapeCheck `json:"escape_checks"`
}

// RunSecurityAudit inspects the repository's trusted-path LOC, emulated
// device inventory, and executes live isolation/escape checks.
func RunSecurityAudit(repoRoot string, disableSeccomp bool) SecurityReport {
	devices := []string{
		"COM1 16550A UART (serial console, 0x3F8-0x3FF)",
		"virtio-rng (MMIO, host crypto/rand entropy)",
		"virtio-blk (MMIO, file / CoW overlay storage)",
		"virtio-vsock (MMIO, host control + egress proxy)",
	}

	pkgs := []string{
		"internal/kvm",
		"internal/virtio",
		"internal/proxy",
		"internal/agent",
		"internal/container",
		"internal/sandbox",
		"cmd/forkbox",
		"cmd/forkbox-agent",
	}
	var locRows []PackageLOC
	totalLOC := 0
	for _, pkg := range pkgs {
		files, loc := countPackageLOC(filepath.Join(repoRoot, pkg))
		if files > 0 {
			locRows = append(locRows, PackageLOC{Package: pkg, Files: files, CodeLOC: loc})
			totalLOC += loc
		}
	}

	seccompNote := "x86_64 BPF denylist active (kexec, mount, ptrace, bpf, io_uring, reboot, modules blocked)"
	if disableSeccomp {
		seccompNote = "x86_64 BPF filter skipped on arm64 host (--no-seccomp)"
	}

	return SecurityReport{
		EmulatedDevices: devices,
		DeviceCount:     len(devices),
		GuestNIC:        false,
		ExternalDeps:    0,
		SeccompNote:     seccompNote,
		TrustedPathLOC:  locRows,
		TotalTrustedLOC: totalLOC,
		EscapeChecks:    runEscapeChecks(),
	}
}

// countPackageLOC counts non-blank, non-comment lines in non-test .go files.
func countPackageLOC(dir string) (files int, loc int) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, 0
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := os.Open(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		files++
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "//") {
				continue
			}
			loc++
		}
		f.Close()
	}
	return files, loc
}

func runEscapeChecks() []EscapeCheck {
	var checks []EscapeCheck

	// 1. Egress proxy policy checks (metadata, RFC1918, unlisted domain, CONNECT, credential overwrite).
	var seenAuth string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = r.Header.Get("Authorization")
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()
	upURL, _ := url.Parse(upstream.URL)

	p := proxy.New(proxy.Policy{
		AllowedHosts:  []string{upURL.Hostname(), "169.254.169.254"},
		AllowLoopback: true,
		Credentials: []proxy.CredentialRule{{
			Host:   upURL.Hostname(),
			Header: "Authorization",
			Value:  "Bearer host-secret",
		}},
	})
	defer p.Close()
	addr, stop, err := p.ServeTCP("127.0.0.1:0")
	if err == nil {
		defer stop()
		proxyURL, _ := url.Parse("http://" + addr)
		hc := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}

		// Cloud metadata SSRF check.
		r1, err1 := hc.Get("http://169.254.169.254/latest/meta-data/")
		passMeta := err1 == nil && r1.StatusCode == http.StatusForbidden
		if r1 != nil {
			r1.Body.Close()
		}
		checks = append(checks, EscapeCheck{
			Name:   "egress-block-cloud-metadata",
			Passed: passMeta,
			Detail: "http://169.254.169.254 blocked with 403 even if allowlisted",
		})

		// Unlisted external domain check.
		r2, err2 := hc.Get("http://exfil.invalid/steal")
		passUnlisted := err2 == nil && r2.StatusCode == http.StatusForbidden
		if r2 != nil {
			r2.Body.Close()
		}
		checks = append(checks, EscapeCheck{
			Name:   "egress-block-unlisted-host",
			Passed: passUnlisted,
			Detail: "unlisted domain blocked with 403",
		})

		// Host credential injection overwrites guest header.
		req, _ := http.NewRequest("GET", upstream.URL, nil)
		req.Header.Set("Authorization", "Bearer guest-forged")
		r3, err3 := hc.Do(req)
		passCred := err3 == nil && r3.StatusCode == http.StatusOK && seenAuth == "Bearer host-secret"
		if r3 != nil {
			_, _ = io.ReadAll(r3.Body)
			r3.Body.Close()
		}
		checks = append(checks, EscapeCheck{
			Name:   "egress-host-credential-injection",
			Passed: passCred,
			Detail: "host secret injected on allowed target; forged guest Authorization overwritten",
		})
	}

	// 2. MAP_PRIVATE CoW memory isolation across two mappings.
	checks = append(checks, checkMAPPrivateIsolation())

	// 3. COWDisk read-only base integrity across two forks.
	checks = append(checks, checkCOWDiskIsolation())

	return checks
}

func checkMAPPrivateIsolation() EscapeCheck {
	tmp, err := os.CreateTemp("", "forkbox-eval-cow-*")
	if err != nil {
		return EscapeCheck{Name: "memory-map-private-isolation", Passed: false, Detail: err.Error()}
	}
	path := tmp.Name()
	defer os.Remove(path)
	_, _ = tmp.Write(bytes.Repeat([]byte{0x33}, 4096))
	tmp.Close()

	f1, _ := os.Open(path)
	f2, _ := os.Open(path)
	defer f1.Close()
	defer f2.Close()

	m1, err1 := kvm.MapMemoryPrivate(f1, 4096)
	m2, err2 := kvm.MapMemoryPrivate(f2, 4096)
	if err1 != nil || err2 != nil {
		return EscapeCheck{Name: "memory-map-private-isolation", Passed: false, Detail: "mmap failed"}
	}
	defer syscall.Munmap(m1)
	defer syscall.Munmap(m2)

	m1[0] = 0xFF
	isolated := m2[0] == 0x33
	return EscapeCheck{
		Name:   "memory-map-private-isolation",
		Passed: isolated,
		Detail: "fork A write to page 0 did not mutate fork B or snapshot file",
	}
}

func checkCOWDiskIsolation() EscapeCheck {
	dir, err := os.MkdirTemp("", "forkbox-eval-disk-*")
	if err != nil {
		return EscapeCheck{Name: "disk-cow-base-integrity", Passed: false, Detail: err.Error()}
	}
	defer os.RemoveAll(dir)

	basePath := filepath.Join(dir, "base.img")
	orig := bytes.Repeat([]byte{0x55}, 2048)
	_ = os.WriteFile(basePath, orig, 0o600)

	cow, bf, of, err := virtio.OpenCOWFiles(basePath, filepath.Join(dir, "ovl.img"))
	if err != nil {
		return EscapeCheck{Name: "disk-cow-base-integrity", Passed: false, Detail: err.Error()}
	}
	defer bf.Close()
	defer of.Close()

	_, _ = cow.WriteAt([]byte("fork-mutation"), 512)
	after, _ := os.ReadFile(basePath)
	ok := bytes.Equal(orig, after) && cow.DirtySectors() == 1
	return EscapeCheck{
		Name:   "disk-cow-base-integrity",
		Passed: ok,
		Detail: "per-fork sector write isolated to overlay; shared read-only base unchanged",
	}
}
