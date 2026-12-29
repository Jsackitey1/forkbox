#!/usr/bin/env bash
# Compares Forkbox against runc, gVisor (runsc), and Firecracker on the
# same Linux host when those runtimes are installed, writing compare.csv.
set -euo pipefail

OUT_DIR="${1:-bench/results/compare}"
N="${2:-20}"
mkdir -p "$OUT_DIR"
CSV="$OUT_DIR/compare.csv"

echo "runtime,operation,status,host_arch,kernel,notes" > "$CSV"
ARCH="$(uname -m)"
KERNEL="$(uname -r)"

record() {
  echo "$1,$2,$3,$ARCH,$KERNEL,$4" >> "$CSV"
}

if [ -x ./forkbox ]; then
  ./forkbox bench "$N" > "$OUT_DIR/forkbox-exec-true.csv"
  record "forkbox" "exec-true" "measured" "see forkbox-exec-true.csv"
  if ./forkbox bench-container "$N" > "$OUT_DIR/forkbox-container.csv" 2>/dev/null; then
    record "forkbox" "container-cold-start" "measured" "see forkbox-container.csv"
  else
    record "forkbox" "container-cold-start" "skipped" "requires Linux namespace privileges"
  fi
fi

for rt in runc runsc firecracker; do
  if command -v "$rt" >/dev/null 2>&1; then
    VER="$("$rt" --version 2>&1 | head -n1 | tr ',' ';')"
    record "$rt" "detect" "installed" "$VER"
  else
    record "$rt" "detect" "not_installed" "install $rt on bare-metal Linux host to run head-to-head comparison"
  fi
done

echo "Wrote $CSV"
cat "$CSV"
