#!/usr/bin/env bash
# Build the Detonix guest kernel in a container: Firecracker's CI config plus detonix.fragment.
# Build time only. Output is content-addressed by its SHA-256.
set -euo pipefail
KVER="${KVER:-6.18.65}"
KSHA="${KSHA:-c92606f956f09dc50b5a0e2af9e86763fce27ada1647de97f8d1ac8cfc95801d}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
data="${DETONIX_DATA:-$HOME/.local/share/detonix}"
src="$data/dl/kernel"; out="$data/kernels"
mkdir -p "$src" "$out"
work="$(mktemp -d "$out/build.XXXXXX")"
trap 'rm -rf "$work"' EXIT

tarball="$src/linux-$KVER.tar.xz"
[ -f "$tarball" ] || curl -fsSL -o "$tarball" "https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-$KVER.tar.xz"
echo "$KSHA  $tarball" | sha256sum -c --quiet

# The fixed name prefix lets the host's Falco tell this build apart: every compiler and kernel
# tool it runs comes from the container's writable layer, which Falco's "Drop and execute new
# binary" rule otherwise reports, about 1,900 times per build.
docker run --rm --network=bridge --name "detonix-kernel-build-$$" \
    -e KVER="$KVER" -e OWNER="$(id -u):$(id -g)" \
    -v "$src:/src:ro" -v "$here:/cfg:ro" -v "$work:/out" \
    debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 bash /cfg/build-inner.sh

sum="$(sha256sum "$work/vmlinux" | cut -d' ' -f1)"
mv "$work/vmlinux" "$out/vmlinux-$KVER-detonix-$sum"
mv "$work/config" "$out/vmlinux-$KVER-detonix-$sum.config"
ln -sfn "vmlinux-$KVER-detonix-$sum" "$out/vmlinux-detonix"
echo "$out/vmlinux-$KVER-detonix-$sum"
