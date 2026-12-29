IMAGE       ?= forkbox-dev
GOCACHE_VOL ?= forkbox-gocache
VERSION     ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo 0.1.0-dev)
COMMIT      ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo local)
LDFLAGS     := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT)

# Match host architecture so Linux syscalls (clone3/UseCgroupFD, cgroup v2) run natively.
# On arm64, pass --no-seccomp in demos because internal/container/hardening.go currently
# installs an x86_64-only seccomp BPF filter.
HOST_ARCH := $(shell uname -m)
ifeq ($(HOST_ARCH),arm64)
  PLATFORM  ?= linux/arm64
  RUN_FLAGS ?= --no-seccomp
else ifeq ($(HOST_ARCH),aarch64)
  PLATFORM  ?= linux/arm64
  RUN_FLAGS ?= --no-seccomp
else
  PLATFORM  ?= linux/amd64
  RUN_FLAGS ?=
endif

DOCKER_RUN = docker run --rm --privileged --cgroupns=private \
	--platform $(PLATFORM) \
	-v "$(CURDIR):/workspace" \
	-v "$(GOCACHE_VOL):/root/.cache/go-build" \
	-w /workspace \
	$(IMAGE)

.PHONY: help dev-build shell fmt lint build build-agent vet test test-race probe bench bench-container bench-pause demo-stage1 demo-stage2 demo-stage6 eval clean

help: ## Show available targets
	@grep -E '^[a-zA-Z0-9_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2}'

dev-build: ## Build the Linux dev container image (includes Go 1.23 and /opt/alpine-rootfs)
	docker build --platform $(PLATFORM) -f Dockerfile.dev -t $(IMAGE) .

shell: ## Open an interactive Linux shell inside the dev container
	docker run --rm -it --privileged --cgroupns=private \
		--platform $(PLATFORM) \
		-v "$(CURDIR):/workspace" \
		-v "$(GOCACHE_VOL):/root/.cache/go-build" \
		-w /workspace \
		$(IMAGE) bash

fmt: ## Format all Go files with gofmt -s
	$(DOCKER_RUN) gofmt -s -w .

lint: ## Check formatting (gofmt -s) and run go vet
	$(DOCKER_RUN) bash -c 'unfmt=$$(gofmt -s -l .); if [ -n "$$unfmt" ]; then echo "Needs gofmt:"; echo "$$unfmt"; exit 1; fi; go vet ./...'

build: ## Build the Linux ./forkbox binary inside the dev container
	$(DOCKER_RUN) go build -ldflags "$(LDFLAGS)" -o /workspace/forkbox ./cmd/forkbox

build-agent: ## Build the static Linux x86_64 guest agent binary (./forkbox-agent)
	$(DOCKER_RUN) env CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o /workspace/forkbox-agent ./cmd/forkbox-agent

vet: ## Run go vet inside the dev container
	$(DOCKER_RUN) go vet ./...

test: ## Run go vet and go test inside the dev container
	$(DOCKER_RUN) bash -c 'go vet ./... && go test -v ./...'

test-race: ## Run go vet and uncached race-detector tests inside the dev container
	$(DOCKER_RUN) bash -c 'go vet ./... && go test -count=1 -race ./...'

probe: build ## Run Stage 0 host probe inside the dev container
	$(DOCKER_RUN) ./forkbox probe

bench: build ## Run Stage 0 exec-true baseline benchmark (N=50 default)
	$(DOCKER_RUN) ./forkbox bench $(N)

bench-container: build ## Run Stage 1 container cold-start benchmark (N=50 default)
	$(DOCKER_RUN) ./forkbox bench-container $(N)

bench-pause: build ## Run Stage 2 pause/resume benchmark (N=50 default)
	$(DOCKER_RUN) ./forkbox bench-pause $(N)

demo-stage1: build ## Run Stage 1 isolation demo (Alpine rootfs, PID 1, limits, caps)
	$(DOCKER_RUN) bash -c 'set -e; \
		echo "=== Isolated hostname, PID 1, and Alpine rootfs ==="; \
		./forkbox run $(RUN_FLAGS) --rootfs /opt/alpine-rootfs --hostname sandbox-demo --memory-mb 64 --pids-max 32 --cpu-percent 50 -- /bin/sh -c " \
			echo hostname=\$$(hostname); \
			echo pid=\$$\$$; \
			grep PRETTY_NAME /etc/os-release; \
			ps aux; \
			echo \"Testing blocked operation (mount):\"; \
			mount -t tmpfs tmpfs /tmp 2>&1 || true \
		"'

demo-stage2: build ## Run Stage 2 detached lifecycle demo (start, pause, checkpoint, restore, kill)
	$(DOCKER_RUN) bash -c 'set -euo pipefail; \
		export FORKBOX_STATE_DIR=/tmp/fb-demo-state; \
		rm -rf /tmp/fb-demo-state /tmp/fb-demo-ckpt; \
		echo "=== Start detached container ==="; \
		./forkbox run $(RUN_FLAGS) --detach --id demo1 -- /bin/sh -c "i=0; while true; do i=\$$((i+1)); echo count=\$$i; sleep 1; done"; \
		sleep 1.2; \
		./forkbox ps; \
		echo "=== Pause & verify freezer ==="; \
		./forkbox pause demo1; \
		./forkbox ps; \
		echo "=== Checkpoint ==="; \
		./forkbox checkpoint demo1 --out /tmp/fb-demo-ckpt; \
		echo "=== Resume & Restore ==="; \
		./forkbox resume demo1; \
		./forkbox restore /tmp/fb-demo-ckpt --id demo2; \
		./forkbox ps; \
		echo "=== Cleanup ==="; \
		./forkbox kill demo1; \
		./forkbox kill demo2; \
		rm -rf /tmp/fb-demo-state /tmp/fb-demo-ckpt'

demo-stage6: build ## Run Stage 6 agent sandbox demo (warm pool, egress proxy, idle hibernate, fork)
	$(DOCKER_RUN) ./forkbox demo-stage6

eval: build ## Run Stage 7 evaluation suite (CSVs, SVG charts, docs/evaluation.md)
	$(DOCKER_RUN) ./forkbox eval --out bench/results/docker-$(HOST_ARCH) --charts docs/charts --report docs/evaluation.md

clean: ## Remove built binaries and local checkpoint dirs
	rm -rf forkbox forkbox-agent forkbox-checkpoint-*
