#!/usr/bin/env bash
# Runs inside the build container. /src holds the kernel tarball, /cfg the configs, /out the result.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends build-essential bc bison flex libelf-dev libssl-dev \
    dwarves cpio xz-utils zstd python3 ca-certificates kmod >/dev/null
mkdir -p /build && cd /build
tar -xf "/src/linux-$KVER.tar.xz" --strip-components=1
cp /cfg/firecracker-ci-6.18.config .config
scripts/kconfig/merge_config.sh -m .config /cfg/detonix.fragment >/dev/null
make olddefconfig >/dev/null
for want in BPF_JIT DEBUG_INFO_BTF FTRACE_SYSCALLS KPROBES BPF_EVENTS; do
    grep -q "^CONFIG_$want=y" .config || { echo "config option $want did not stick" >&2; exit 1; }
done
for unwanted in IO_URING; do
    if grep -q "^CONFIG_$unwanted=y" .config; then echo "config option $unwanted is still on" >&2; exit 1; fi
done
make -j"$(nproc)" vmlinux 2>&1 | tail -5
strip --strip-debug -o /out/vmlinux vmlinux
cp .config /out/config
chown "$OWNER" /out/vmlinux /out/config
