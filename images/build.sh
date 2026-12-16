#!/usr/bin/env bash
# Build the guest root filesystem: docker build → docker export → squashfs.
# Docker is used here and nowhere else. Output is content-addressed by its SHA-256.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
out="${DETONIX_IMAGE_DIR:-$HOME/.local/share/detonix/images}"
tag="detonix-guest-build:latest"
mkdir -p "$out"

docker build --quiet -t "$tag" "$here" >/dev/null
cid="$(docker create "$tag" /bin/true)"
trap 'docker rm -f "$cid" >/dev/null 2>&1 || true' EXIT

tmp="$(mktemp "$out/rootfs.XXXXXX.squashfs")"
rm -f "$tmp"
# -tar reads the exported filesystem from stdin, so file ownership is preserved without root.
docker export "$cid" | mksquashfs - "$tmp" -tar -comp zstd -Xcompression-level 15 \
    -no-progress -noappend -quiet

sum="$(sha256sum "$tmp" | cut -d' ' -f1)"
mv "$tmp" "$out/rootfs-$sum.squashfs"
ln -sfn "rootfs-$sum.squashfs" "$out/rootfs.squashfs"
echo "$out/rootfs-$sum.squashfs"
