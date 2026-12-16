#!/usr/bin/env bash
# Build the guest root filesystem: docker build → docker export → squashfs.
# Docker is used here and nowhere else. Output is content-addressed by its SHA-256.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
out="${DETONIX_IMAGE_DIR:-$HOME/.local/share/detonix/images}"
tag="detonix-guest-build:latest"
mkdir -p "$out"

# The guest's PID 1 is the only part of Detonix inside the image.
mkdir -p "$here/.build"
(cd "$here/.." && CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o "$here/.build/dtx-init" ./cmd/detonix-guest)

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

# What the image contains, for the run manifest.
cc="$(sed -n 's/^ARG CLAUDE_CODE_VERSION=//p' "$here/Dockerfile")"
fc="$("${DETONIX_FIRECRACKER:-$HOME/.local/share/detonix/bin/firecracker}" --version 2>/dev/null | sed -n 's/^Firecracker v//p' | head -1)"
printf '{"claude_code":"%s","firecracker":"%s","rootfs":"sha256:%s"}\n' "$cc" "$fc" "$sum" > "$out/versions.json"
echo "$out/rootfs-$sum.squashfs"
