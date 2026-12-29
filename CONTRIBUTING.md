# Contributing to Forkbox

Contributions, bug reports, and bare-metal KVM test reports are welcome.

## Design Principles

- **Zero external dependencies:** `go.mod` uses only the Go standard library (`Go 1.23+`). Keep it that way unless there is an extraordinary reason.
- **Minimal trusted surface:** Every emulated device parses untrusted guest input. Prefer small, auditable code with explicit bounds checks over feature sprawl.
- **Testable without `/dev/kvm`:** Keep kernel struct layouts, page tables, virtqueue parsing, snapshot serialization, proxy rules, and CLI parsers testable in standard unit tests on any machine.
- **Honest benchmarks:** Always label host architecture, kernel, and virtualization layer when reporting numbers.

## Local Development

On macOS or any Docker host, use the bundled Linux dev container:

```bash
make dev-build     # build the Linux Go 1.23 + Alpine rootfs dev image once
make test-race     # run go vet + go test -count=1 -race ./...
make lint          # check gofmt -s and go vet
make build         # build ./forkbox
make build-agent   # build static linux/amd64 ./forkbox-agent
make demo-stage1   # Stage 1 container isolation demo
make demo-stage2   # Stage 2 pause/resume/checkpoint demo
make demo-stage6   # Stage 6 warm pool, egress proxy, hibernate, fork demo
make eval          # regenerate benchmark CSVs, SVG charts, and docs/evaluation.md
```

On native Linux (Go 1.23+):

```bash
gofmt -s -w .
go vet ./...
go test -count=1 -race ./...
```

## Pull Request Checklist

- [ ] Code is formatted with `gofmt -s`
- [ ] `go vet ./...` and `go test -count=1 -race ./...` pass
- [ ] Both `linux/amd64` (`cmd/forkbox` and `cmd/forkbox-agent`) and `linux/arm64` build cleanly
- [ ] New behavior includes unit tests that run without requiring `/dev/kvm`
- [ ] Docs (`README.md`, `docs/architecture.md`) updated if CLI flags or formats changed
