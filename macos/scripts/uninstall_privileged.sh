#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "[ERR] Run with sudo: sudo $0" >&2
  exit 1
fi

if [[ -x /usr/local/libexec/vpn-ks ]]; then
  /usr/local/libexec/vpn-ks uninstall || true
fi

launchctl bootout system/com.killswitch.vpn.boot >/dev/null 2>&1 || true

rm -f /Library/LaunchDaemons/com.killswitch.vpn.boot.plist \
      /var/log/vpn-ks-boot.log \
      /usr/local/libexec/vpn-ks \
      /usr/local/bin/vpn-ks \
      /etc/sudoers.d/kill-switch \
      /etc/sudoers.d/vpnhub-ks

echo "[OK] VPN Kill Switch helper, startup daemon, sudoers rule, and pf anchor removed."
