#!/usr/bin/env bash
# Install the privileged half of Detonix. Run as root, from a checkout:
#
#   sudo packaging/install-helper.sh <user> [firecracker-dir]
#
# It creates an account for the VMs to run as, installs root-owned copies of firecracker,
# jailer and detonix-netd, writes /etc/detonix/netd.json and enables a systemd socket that
# only <user> can connect to. It touches nothing else. Undo with packaging/uninstall-helper.sh.
set -euo pipefail

[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
user="${1:?usage: install-helper.sh <user> [firecracker-dir]}"
uid="$(id -u "$user")"
[ "$uid" -ne 0 ] || { echo "the user must not be root" >&2; exit 1; }
home="$(getent passwd "$user" | cut -d: -f6)"
fcdir="${2:-$home/.local/share/detonix/bin}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
netd="${DETONIX_NETD_BIN:-$here/../bin/detonix-netd}"
for f in "$fcdir/firecracker" "$fcdir/jailer" "$netd"; do
    [ -f "$f" ] || { echo "missing $f" >&2; exit 1; }
done
for tool in ip nft mkfs.ext4 sysctl; do
    command -v "$tool" >/dev/null || { echo "missing required tool: $tool" >&2; exit 1; }
done

getent passwd detonix-vm >/dev/null || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin detonix-vm
vmuid="$(id -u detonix-vm)"; vmgid="$(id -g detonix-vm)"

install -d -o root -g root -m 0755 /usr/local/lib/detonix /etc/detonix
install -d -o root -g root -m 0711 /var/lib/detonix /var/lib/detonix/jails
install -o root -g root -m 0755 "$fcdir/firecracker" "$fcdir/jailer" "$netd" /usr/local/lib/detonix/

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

install -o root -g root -m 0644 "$here/systemd/detonix-netd.service" /etc/systemd/system/detonix-netd.service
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
