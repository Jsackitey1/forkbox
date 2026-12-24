#!/usr/bin/env bash
set -euo pipefail

# Delegate cgroup v2 controllers (cpu, memory, pids) to child cgroups created
# under /sys/fs/cgroup/forkbox-*. Cgroup v2 forbids enabling subtree_control
# while processes live in the root cgroup ("no internal processes" rule), so
# move existing processes into a dedicated /sys/fs/cgroup/init leaf first.
if [[ -f /sys/fs/cgroup/cgroup.controllers && -w /sys/fs/cgroup/cgroup.subtree_control ]]; then
    mkdir -p /sys/fs/cgroup/init
    while read -r pid; do
        [[ -n "$pid" ]] && echo "$pid" > /sys/fs/cgroup/init/cgroup.procs 2>/dev/null || true
    done < /sys/fs/cgroup/cgroup.procs

    for ctrl in cpu memory pids; do
        if grep -qw "$ctrl" /sys/fs/cgroup/cgroup.controllers; then
            echo "+$ctrl" > /sys/fs/cgroup/cgroup.subtree_control 2>/dev/null || true
        fi
    done
fi

exec "$@"
