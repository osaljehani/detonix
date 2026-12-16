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
# A source that is a symbolic link is refused. If a step fails after the confirmation, the
# files, account and directories are put back as they were.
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

# Stage the files where only root can reach them. Everything after this point reads the
# staged copies, so what is hashed and confirmed is exactly what gets installed.
libdir=/usr/local/lib/detonix
stage=""
made_dirs=()      # directories this run created, oldest first
dests=()          # files this run replaces or creates
committing=0      # 1 while installed files are being replaced
done_ok=0
created_user=0
# shellcheck disable=SC2317  # runs from the EXIT trap
cleanup() {
    local i
    if [ "$committing" -eq 1 ] && [ "$done_ok" -eq 0 ]; then
        echo "the install failed part-way; putting back what was there before" >&2
        # backup/5 is the socket unit: without one this was a first install, so switch it off.
        [ -e "$stage/backup/5" ] || systemctl disable --now detonix-netd.socket 2>/dev/null || true
        for i in "${!dests[@]}"; do
            rm -f "${dests[$i]}.new"
            if [ -e "$stage/backup/$i" ]; then
                mv -f "$stage/backup/$i" "${dests[$i]}" || echo "could not restore ${dests[$i]}" >&2
            else
                rm -f "${dests[$i]}" || echo "could not remove ${dests[$i]}" >&2
            fi
        done
        systemctl daemon-reload || true
    fi
    if [ "$done_ok" -eq 0 ]; then
        [ "$created_user" -eq 0 ] || userdel detonix-vm || true
        for ((i = ${#made_dirs[@]} - 1; i >= 0; i--)); do
            [ "${made_dirs[$i]}" = "$libdir" ] || rmdir "${made_dirs[$i]}" 2>/dev/null || true
        done
    fi
    [ -z "$stage" ] || rm -rf "$stage"
    if [ "$done_ok" -eq 0 ] && [ "${made_dirs[0]:-}" = "$libdir" ]; then
        rmdir "$libdir" 2>/dev/null || true
    fi
}
trap cleanup EXIT
make_dir() { # make_dir <mode> <dir>
    [ -d "$2" ] && return 0
    install -d -o root -g root -m "$1" "$2"
    made_dirs+=("$2")
}
# Copy without following a link in the last path component, then look at what arrived: a
# check on the source could be outrun, a check on the root-only copy cannot.
stage_file() { # stage_file <source> <name> <mode>
    cp -P -- "$1" "$stage/$2"
    if [ -L "$stage/$2" ] || [ ! -f "$stage/$2" ]; then
        echo "refusing: $1 is a symbolic link or not a regular file; give the file itself" >&2
        exit 1
    fi
    chown root:root "$stage/$2"
    chmod "$3" "$stage/$2"
}
make_dir 0755 "$libdir"
stage="$(mktemp -d "$libdir/.stage.XXXXXX")"
chmod 0700 "$stage"
stage_file "$fcdir/firecracker" firecracker 0755
stage_file "$fcdir/jailer" jailer 0755
stage_file "$netd" detonix-netd 0755
stage_file "$unit" detonix-netd.service 0644
stage_file "$pins" firecracker.sha256 0600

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
# Prepare everything that can fail before any installed file is touched.
if ! getent passwd detonix-vm >/dev/null; then
    useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin detonix-vm
    created_user=1
fi
vmuid="$(id -u detonix-vm)"; vmgid="$(id -g detonix-vm)"

cat > "$stage/netd.json" <<JSON
{
  "allow_uid": $uid,
  "vm_uid": $vmuid,
  "vm_gid": $vmgid,
  "firecracker": "/usr/local/lib/detonix/firecracker",
  "jailer": "/usr/local/lib/detonix/jailer",
  "jail_base": "/var/lib/detonix/jails"
}
JSON
cat > "$stage/detonix-netd.socket" <<UNIT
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

make_dir 0755 /etc/detonix
make_dir 0711 /var/lib/detonix
make_dir 0711 /var/lib/detonix/jails

# Replace the installed files. Each one is copied next to its destination and renamed into
# place, and the old one is kept until the end: a failure from here on puts everything back.
names=(firecracker jailer detonix-netd netd.json detonix-netd.service detonix-netd.socket)
modes=(0755 0755 0755 0644 0644 0644)
dests=("$libdir/firecracker" "$libdir/jailer" "$libdir/detonix-netd" /etc/detonix/netd.json
    /etc/systemd/system/detonix-netd.service /etc/systemd/system/detonix-netd.socket)
mkdir "$stage/backup"
for i in "${!dests[@]}"; do
    [ ! -e "${dests[$i]}" ] || cp -a -- "${dests[$i]}" "$stage/backup/$i"
done
committing=1
for i in "${!dests[@]}"; do
    install -o root -g root -m "${modes[$i]}" "$stage/${names[$i]}" "${dests[$i]}.new"
    mv -f "${dests[$i]}.new" "${dests[$i]}"
done
systemctl daemon-reload
systemctl enable --now detonix-netd.socket
done_ok=1
systemctl try-restart detonix-netd.service || true
echo "detonix-netd installed: serving uid $uid, VMs run as uid $vmuid"
exit 0
}
