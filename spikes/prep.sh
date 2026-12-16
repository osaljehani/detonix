#!/usr/bin/env bash
# Build the spike guest binary and append it to a copy of the base squashfs as /dtx-init.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
data="${DETONIX_DATA:-$HOME/.local/share/detonix}"
cache="$here/.cache"; mkdir -p "$cache/stage"
(cd "$here/.." && CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o "$cache/stage/dtx-init" ./spikes/guest)
# Everything the spikes add lives in two new top-level entries, /dtx-init and /dtx, because
# mksquashfs cannot merge into directories that already exist in the image.
rm -rf "$cache/stage/dtx"; mkdir -p "$cache/stage/dtx"
cp -r "$here/fixtures" "$cache/stage/dtx/fixtures"
cp -r "$here/../rules/falco" "$cache/stage/dtx/falco"
cp -f "$(readlink -f "$data/images/rootfs.squashfs")" "$cache/rootfs.squashfs"
chmod u+w "$cache/rootfs.squashfs"
mksquashfs "$cache/stage/dtx-init" "$cache/stage/dtx" "$cache/rootfs.squashfs" -all-root -no-progress -quiet >/dev/null
echo "$cache/rootfs.squashfs"
