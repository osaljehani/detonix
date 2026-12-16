#!/usr/bin/env bash
# Remove what install-helper.sh installed. Run as root. Evidence under ~/.local/share/detonix
# is not touched.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
systemctl disable --now detonix-netd.socket detonix-netd.service 2>/dev/null || true
rm -f /etc/systemd/system/detonix-netd.socket /etc/systemd/system/detonix-netd.service
systemctl daemon-reload
for cg in /sys/fs/cgroup/detonix/dtx-*; do
  [ -d "$cg" ] && { echo 1 > "$cg/cgroup.kill" 2>/dev/null || true; }
done
sleep 1
for cg in /sys/fs/cgroup/detonix/dtx-*; do [ -d "$cg" ] && rmdir "$cg" 2>/dev/null || true; done
for ns in $(ip netns list | awk '{print $1}' | grep '^dtx-' || true); do ip netns del "$ns"; done
rm -rf /var/lib/detonix /usr/local/lib/detonix /etc/detonix
rmdir /sys/fs/cgroup/detonix 2>/dev/null || true
getent passwd detonix-vm >/dev/null && userdel detonix-vm || true
echo "detonix-netd removed"
