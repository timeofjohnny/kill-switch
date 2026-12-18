#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "[ERR] Run with sudo: sudo $0" >&2
  exit 1
fi

if [[ -x /usr/local/libexec/vpn-ks ]]; then
  /usr/local/libexec/vpn-ks uninstall || true
fi

rm -f /usr/local/libexec/vpn-ks \
      /usr/local/bin/vpn-ks \
      /etc/sudoers.d/kill-switch \
      /etc/sudoers.d/vpnhub-ks

echo "[OK] VPN Kill Switch helper, sudoers rule, and pf anchor removed."
