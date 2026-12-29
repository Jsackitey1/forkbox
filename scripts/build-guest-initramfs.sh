#!/usr/bin/env bash
# Builds a minimal Linux x86_64 BusyBox + forkbox-agent initramfs for
# booting Forkbox Stage 3-6 microVMs on a KVM host.
#
# Output: guest/initramfs.cpio.gz
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
OUT_FILE="${1:-$ROOT_DIR/guest/initramfs.cpio.gz}"
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

echo "Building static linux/amd64 forkbox-agent..."
(cd "$ROOT_DIR" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o "$WORK_DIR/forkbox-agent" ./cmd/forkbox-agent)

BUSYBOX_BIN="$(command -v busybox || true)"
if [ -z "$BUSYBOX_BIN" ] && [ -x /opt/alpine-rootfs/bin/busybox ]; then
  BUSYBOX_BIN="/opt/alpine-rootfs/bin/busybox"
fi
if [ -z "$BUSYBOX_BIN" ]; then
  echo "error: busybox binary not found (install busybox-static or run inside forkbox-dev)" >&2
  exit 1
fi

INITRD="$WORK_DIR/rootfs"
mkdir -p "$INITRD"/{bin,sbin,etc,proc,sys,dev,tmp,usr/bin,usr/sbin}
cp "$BUSYBOX_BIN" "$INITRD/bin/busybox"
chmod 0755 "$INITRD/bin/busybox"
for applet in sh ash ls cat echo uname ps mount mkdir rm cp mv tr head tail sleep true false; do
  ln -sf busybox "$INITRD/bin/$applet"
done
cp "$WORK_DIR/forkbox-agent" "$INITRD/usr/bin/forkbox-agent"
chmod 0755 "$INITRD/usr/bin/forkbox-agent"

cat > "$INITRD/init" <<'EOF'
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
echo "forkbox guest init: starting forkbox-agent on AF_VSOCK port 5000"
/usr/bin/forkbox-agent --port 5000 &
exec /bin/sh
EOF
chmod 0755 "$INITRD/init"

mkdir -p "$(dirname "$OUT_FILE")"
(cd "$INITRD" && find . -print0 | cpio --null -ov --format=newc 2>/dev/null | gzip -9 > "$OUT_FILE")
echo "Built $OUT_FILE ($(wc -c < "$OUT_FILE") bytes)"
