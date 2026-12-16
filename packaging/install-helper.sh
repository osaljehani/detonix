#!/usr/bin/env bash
# Install the privileged half of Detonix. Run as root, from a checkout:
#
#   sudo packaging/install-helper.sh [--yes] [--allow-unpinned] <user> [firecracker-dir]
#
# It creates an account for the VMs to run as, installs root-owned copies of firecracker,
# jailer and detonix-netd, writes /etc/detonix/netd.json and enables a systemd socket that
# only <user> can connect to. It touches nothing else. Undo with packaging/uninstall-helper.sh.
#
# The three binaries come from directories that <user> can write to, so the script first
# copies them to a root-only directory, prints the SHA-256 of each copy and asks before it
# installs those copies. firecracker and jailer must match packaging/firecracker.sha256.
# The service unit and the pin file are staged the same way. The checkout itself has to be
# trustworthy at the moment the script starts: the script and the pins are read from it.
#
#   --yes             do not ask (for scripts); the pinned hashes are still enforced
#   --allow-unpinned  accept a firecracker or jailer that is not the pinned release
set -euo pipefail

# Bash reads a script as it runs it. The braces make it read everything up to the closing
# one first, so a change to this file while it waits at the prompt is never executed.
{
usage="usage: install-helper.sh [--yes] [--allow-unpinned] <user> [firecracker-dir]"
yes=0
allow_unpinned=0
while [ $# -gt 0 ]; do
    case "$1" in
        --yes) yes=1 ;;
        --allow-unpinned) allow_unpinned=1 ;;
        --) shift; break ;;
        -*) echo "unknown option: $1" >&2; echo "$usage" >&2; exit 2 ;;
        *) break ;;
    esac
    shift
done

[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
user="${1:?$usage}"
uid="$(id -u "$user")"
[ "$uid" -ne 0 ] || { echo "the user must not be root" >&2; exit 1; }
home="$(getent passwd "$user" | cut -d: -f6)"
fcdir="${2:-$home/.local/share/detonix/bin}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
netd="${DETONIX_NETD_BIN:-$here/../bin/detonix-netd}"
pins="$here/firecracker.sha256"
unit="$here/systemd/detonix-netd.service"
for f in "$fcdir/firecracker" "$fcdir/jailer" "$netd" "$pins" "$unit"; do
    [ -f "$f" ] || { echo "missing $f" >&2; exit 1; }
done
for tool in ip nft mkfs.ext4 sysctl sha256sum; do
    command -v "$tool" >/dev/null || { echo "missing required tool: $tool" >&2; exit 1; }
done

# Stage the binaries where only root can reach them. Everything after this point reads the
# staged copies, so what is hashed and confirmed is exactly what gets installed.
libdir=/usr/local/lib/detonix
made_libdir=0
stage=""
# shellcheck disable=SC2317  # runs from the EXIT trap
cleanup() {
    [ -z "$stage" ] || rm -rf "$stage"
    [ "$made_libdir" -eq 0 ] || rmdir "$libdir" 2>/dev/null || true
}
trap cleanup EXIT
if [ ! -d "$libdir" ]; then
    install -d -o root -g root -m 0755 "$libdir"
    made_libdir=1
fi
stage="$(mktemp -d "$libdir/.stage.XXXXXX")"
chmod 0700 "$stage"
install -o root -g root -m 0755 "$fcdir/firecracker" "$stage/firecracker"
install -o root -g root -m 0755 "$fcdir/jailer" "$stage/jailer"
install -o root -g root -m 0755 "$netd" "$stage/detonix-netd"
install -o root -g root -m 0644 "$unit" "$stage/detonix-netd.service"
install -o root -g root -m 0600 "$pins" "$stage/firecracker.sha256"

sum() { sha256sum "$1" | cut -d' ' -f1; }
unpinned=0
echo "Binaries to install as root in $libdir:"
for name in firecracker jailer; do
    got="$(sum "$stage/$name")"
    want="$(awk -v n="$name" '$1 !~ /^#/ && $2 == n { print $1 }' "$stage/firecracker.sha256")"
    if [ -n "$want" ] && [ "$got" = "$want" ]; then
        verdict="matches pinned release"
    else
        verdict="does NOT match pinned release"
        unpinned=1
    fi
    printf '  %-13s %s\n                from %s\n                %s\n' "$name" "$got" "$fcdir/$name" "$verdict"
done
printf '  %-13s %s\n                from %s\n                built locally, no pin: compare with sha256sum of your build\n' \
    detonix-netd "$(sum "$stage/detonix-netd")" "$netd"
printf 'Service unit to install in /etc/systemd/system:\n  %-13s %s\n                from %s\n' \
    unit "$(sum "$stage/detonix-netd.service")" "$unit"

if [ "$unpinned" -eq 1 ] && [ "$allow_unpinned" -eq 0 ]; then
    echo "refusing: firecracker or jailer is not the release pinned in $pins" >&2
    echo "nothing was installed; pass --allow-unpinned if this is intended" >&2
    exit 1
fi
if [ "$yes" -eq 0 ]; then
    if [ ! -t 0 ]; then
        echo "refusing: not a terminal, so nobody can confirm; nothing was installed" >&2
        echo "check the hashes above and pass --yes" >&2
        exit 1
    fi
    read -r -p "Install these as root? [y/N] " answer || answer=""
    case "$answer" in
        y|Y|yes|YES) ;;
        *) echo "nothing was installed" >&2; exit 1 ;;
    esac
fi
made_libdir=0

getent passwd detonix-vm >/dev/null || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin detonix-vm
vmuid="$(id -u detonix-vm)"; vmgid="$(id -g detonix-vm)"

install -d -o root -g root -m 0755 "$libdir" /etc/detonix
install -d -o root -g root -m 0711 /var/lib/detonix /var/lib/detonix/jails
install -o root -g root -m 0755 "$stage/firecracker" "$stage/jailer" "$stage/detonix-netd" "$libdir/"

cat > /etc/detonix/netd.json <<JSON
{
  "allow_uid": $uid,
  "vm_uid": $vmuid,
  "vm_gid": $vmgid,
  "firecracker": "/usr/local/lib/detonix/firecracker",
  "jailer": "/usr/local/lib/detonix/jailer",
  "jail_base": "/var/lib/detonix/jails"
}
JSON
chmod 0644 /etc/detonix/netd.json

install -o root -g root -m 0644 "$stage/detonix-netd.service" /etc/systemd/system/detonix-netd.service
cat > /etc/systemd/system/detonix-netd.socket <<UNIT
[Unit]
Description=Detonix root helper socket

[Socket]
ListenStream=/run/detonix/netd.sock
SocketUser=$user
SocketGroup=root
SocketMode=0600
DirectoryMode=0755

[Install]
WantedBy=sockets.target
UNIT
systemctl daemon-reload
systemctl enable --now detonix-netd.socket
systemctl try-restart detonix-netd.service || true
echo "detonix-netd installed: serving uid $uid, VMs run as uid $vmuid"
exit 0
}
