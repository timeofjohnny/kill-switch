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
launchctl bootout system/com.killswitch.vpn.dns >/dev/null 2>&1 || true

rm -f /Library/LaunchDaemons/com.killswitch.vpn.boot.plist \
      /Library/LaunchDaemons/com.killswitch.vpn.dns.plist \
      /var/log/vpn-ks-boot.log \
      /var/log/vpn-ks-dns.log \
      /usr/local/libexec/vpn-ks \
      /usr/local/libexec/vpn-ks-dns \
      /usr/local/bin/vpn-ks \
      /etc/sudoers.d/kill-switch \
      /etc/sudoers.d/vpnhub-ks

# Safely remove any 127.0.0.1:10535 nameserver-policy references from Clash Mi settings so DIRECT domains never break
TARGET_USER="${SUDO_USER:-}"
if [[ -n "${TARGET_USER}" && "${TARGET_USER}" != "root" ]]; then
  /usr/bin/python3 - "${TARGET_USER}" <<'PY' 2>/dev/null || true
import json, pwd, sys
from pathlib import Path
home = Path(pwd.getpwnam(sys.argv[1]).pw_dir)
sc_path = home / "Library/Group Containers/group.com.nebula.clashmi/service_core_setting.json"
if sc_path.exists():
    data = json.loads(sc_path.read_text(encoding="utf-8"))
    dns = data.get("dns")
    if isinstance(dns, dict):
        pol = dns.get("nameserver-policy")
        if isinstance(pol, dict):
            cleaned = {k: v for k, v in pol.items() if v != ["127.0.0.1:10535"] and v != "127.0.0.1:10535"}
            if cleaned != pol:
                dns["nameserver-policy"] = cleaned or None
                if not cleaned:
                    dns["direct-nameserver-follow-policy"] = False
                sc_path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
PY
  TARGET_HOME="$(/usr/bin/python3 -c 'import pwd,sys; print(pwd.getpwnam(sys.argv[1]).pw_dir)' "${TARGET_USER}" 2>/dev/null || true)"
  if [[ -n "${TARGET_HOME}" && -f "${TARGET_HOME}/vpn-hub/scripts/build_config.py" ]]; then
    sudo -u "${TARGET_USER}" /usr/bin/env PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin" \
      python3 "${TARGET_HOME}/vpn-hub/scripts/build_config.py" --providers-only >/dev/null 2>&1 || true
  fi
fi

echo "[OK] VPN Kill Switch helper, DNS bridge, startup daemon, sudoers rule, and pf anchor removed."
