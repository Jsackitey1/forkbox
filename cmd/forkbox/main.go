// Command forkbox is the Stage 0 binary: it probes the host and runs
// the baseline benchmark (process startup) every later stage is
// compared against. Usage: forkbox probe | forkbox bench [n]
package main

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"

	"github.com/Jsackitey1/forkbox/internal/bench"
	"github.com/Jsackitey1/forkbox/internal/hostprobe"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: forkbox probe | forkbox bench [n]")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "probe":
		r := hostprobe.Probe()
		fmt.Printf("os=%s arch=%s kernel=%s cpus=%d\n", r.OS, r.Arch, r.Kernel, r.CPUs)
		fmt.Printf("kvm_device=%v kvm_access=%v virt_flags=%v cgroup_v2=%v\n",
			r.KVMDevice, r.KVMAccess, r.VirtFlags, r.CgroupV2)
		fmt.Println(r.StageReady)
	case "bench":
		n := 50
		if len(os.Args) > 2 {
			v, err := strconv.Atoi(os.Args[2])
			if err != nil || v <= 0 {
				fmt.Fprintln(os.Stderr, "bench: n must be a positive integer")
				os.Exit(2)
			}
			n = v
		}
		// Baseline: fork+exec of /bin/true. Container and microVM
		// cold starts are reported as overhead over this number.
		samples, err := bench.Time("exec-true", n, func() error {
			return exec.Command("/bin/true").Run()
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		summary, err := bench.Summarize(samples)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if err := bench.WriteCSV(os.Stdout, []bench.Summary{summary}); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", os.Args[1])
		os.Exit(2)
	}
}
