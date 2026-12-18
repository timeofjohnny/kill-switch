#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "[ERR] Run with sudo: sudo $0" >&2
  exit 1
fi

TARGET_USER="${SUDO_USER:-${1:-}}"
if [[ -z "${TARGET_USER}" || "${TARGET_USER}" == "root" || ! "${TARGET_USER}" =~ ^[a-zA-Z0-9._-]+$ ]]; then
  echo "[ERR] Could not determine target user. Pass username as arg 1 or run via sudo." >&2
  exit 1
fi
if ! id "${TARGET_USER}" >/dev/null 2>&1; then
  echo "[ERR] User '${TARGET_USER}' does not exist." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_SCRIPT="${2:-}"
if [[ -z "${SRC_SCRIPT}" ]]; then
  if [[ -f "${SCRIPT_DIR}/vpn-ks" ]]; then
    SRC_SCRIPT="${SCRIPT_DIR}/vpn-ks"
  elif [[ -f "${SCRIPT_DIR}/../cli/vpn-ks" ]]; then
    SRC_SCRIPT="${SCRIPT_DIR}/../cli/vpn-ks"
  fi
fi

if [[ -z "${SRC_SCRIPT}" || ! -f "${SRC_SCRIPT}" ]]; then
  echo "[ERR] vpn-ks CLI script not found." >&2
  exit 1
fi

DST_HELPER="/usr/local/libexec/vpn-ks"
DST_DNS="/usr/local/libexec/vpn-ks-dns"
DST_BIN="/usr/local/bin/vpn-ks"
SUDOERS_FILE="/etc/sudoers.d/kill-switch"
DNS_PLIST="/Library/LaunchDaemons/com.killswitch.vpn.dns.plist"

SRC_DNS="${3:-}"
if [[ -z "${SRC_DNS}" ]]; then
  if [[ -x "${SCRIPT_DIR}/vpn-ks-dns" ]]; then
    SRC_DNS="${SCRIPT_DIR}/vpn-ks-dns"
  elif [[ -x "$(dirname "${SRC_SCRIPT}")/vpn-ks-dns" ]]; then
    SRC_DNS="$(dirname "${SRC_SCRIPT}")/vpn-ks-dns"
  fi
fi

mkdir -p /usr/local/libexec /usr/local/bin
install -o root -g wheel -m 755 "${SRC_SCRIPT}" "${DST_HELPER}"
ln -sf "${DST_HELPER}" "${DST_BIN}"
echo "[OK] Installed root-owned helper: ${DST_HELPER} (+ symlink ${DST_BIN})"

if [[ -n "${SRC_DNS}" && -f "${SRC_DNS}" ]]; then
  HAD_DNS_BIN=0
  [[ -f "${DST_DNS}" ]] && HAD_DNS_BIN=1
  install -o root -g wheel -m 755 "${SRC_DNS}" "${DST_DNS}"
  # Enable daemon on fresh DNS bridge install, or reload if already enabled (respect user's OFF toggle on updates)
  if [[ "${HAD_DNS_BIN}" -eq 0 || -f "${DNS_PLIST}" ]]; then
    TMP_PLIST="$(mktemp /tmp/kill-switch-dns-plist.XXXXXX)"
    cat > "${TMP_PLIST}" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.killswitch.vpn.dns</string>
    <key>AssociatedBundleIdentifiers</key>
    <array>
        <string>com.killswitch.vpn.ui</string>
    </array>
    <key>ProgramArguments</key>
    <array>
        <string>${DST_DNS}</string>
        <string>--user</string>
        <string>${TARGET_USER}</string>
        <string>--port</string>
        <string>10535</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardErrorPath</key>
    <string>/var/log/vpn-ks-dns.log</string>
</dict>
</plist>
PLIST
    plutil -lint "${TMP_PLIST}" >/dev/null
    install -o root -g wheel -m 644 "${TMP_PLIST}" "${DNS_PLIST}"
    rm -f "${TMP_PLIST}"
    launchctl bootout system/com.killswitch.vpn.dns >/dev/null 2>&1 || true
    launchctl bootstrap system "${DNS_PLIST}"
    launchctl enable system/com.killswitch.vpn.dns >/dev/null 2>&1 || true
    echo "[OK] Installed & started DNS-to-pf bridge daemon: ${DST_DNS} (127.0.0.1:10535)"
  else
    echo "[OK] Updated DNS-to-pf bridge binary (daemon kept disabled per user toggle): ${DST_DNS}"
  fi
fi

TMP_SUDOERS="$(mktemp /tmp/kill-switch-sudoers.XXXXXX)"
trap 'rm -f "${TMP_SUDOERS}"' EXIT

cat > "${TMP_SUDOERS}" <<EOF
# VPN Kill Switch — strictly scoped passwordless access to root-owned helper only
${TARGET_USER} ALL=(root) NOPASSWD: ${DST_HELPER} on, ${DST_HELPER} off, ${DST_HELPER} status, ${DST_HELPER} status --json, ${DST_HELPER} sync, ${DST_HELPER} direct-sync, ${DST_HELPER} boot-enable, ${DST_HELPER} boot-disable, ${DST_HELPER} dns-enable, ${DST_HELPER} dns-disable
EOF
chmod 440 "${TMP_SUDOERS}"

if ! visudo -cf "${TMP_SUDOERS}" >/dev/null; then
  echo "[ERR] visudo rejected rule — aborting without modifying sudoers!" >&2
  exit 1
fi

install -o root -g wheel -m 440 "${TMP_SUDOERS}" "${SUDOERS_FILE}"
rm -f /etc/sudoers.d/vpnhub-ks
echo "[OK] Installed sudoers rule: ${SUDOERS_FILE} (root:wheel, 440, visudo OK)"

# Seamlessly migrate legacy com.vpnhub.killswitch anchor if present
LEGACY_ANCHOR="com.vpnhub.killswitch"
LEGACY_WAS_ACTIVE=0
if pfctl -a "${LEGACY_ANCHOR}" -s rules 2>/dev/null | grep -q "block drop out quick"; then
  LEGACY_WAS_ACTIVE=1
fi
if [[ -f "/etc/pf.anchors/${LEGACY_ANCHOR}" ]] || grep -q "${LEGACY_ANCHOR}" /etc/pf.conf 2>/dev/null; then
  echo "[..] Migrating legacy anchor ${LEGACY_ANCHOR} -> com.killswitch.vpn..."
  pfctl -a "${LEGACY_ANCHOR}" -F all >/dev/null 2>&1 || true
  if [[ -f "/etc/pf.anchors/${LEGACY_ANCHOR}.token" ]]; then
    OLD_TOK="$(tr -d '[:space:]' < "/etc/pf.anchors/${LEGACY_ANCHOR}.token" || true)"
    [[ -n "${OLD_TOK}" ]] && pfctl -X "${OLD_TOK}" >/dev/null 2>&1 || true
  fi
  rm -f "/etc/pf.anchors/${LEGACY_ANCHOR}" \
        "/etc/pf.anchors/${LEGACY_ANCHOR}.token" \
        "/etc/pf.anchors/com.vpnhub.vpn_servers.txt" \
        "/etc/pf.anchors/com.vpnhub.direct_ips.txt"
  if [[ -f /etc/pf.conf ]]; then
    grep -v -E "(${LEGACY_ANCHOR}|# VPN Hub Kill Switch)" /etc/pf.conf > "${TMP_SUDOERS}.pf"
    cat "${TMP_SUDOERS}.pf" > /etc/pf.conf
    rm -f "${TMP_SUDOERS}.pf"
    pfctl -f /etc/pf.conf >/dev/null 2>&1 || true
  fi
  if [[ "${LEGACY_WAS_ACTIVE}" -eq 1 ]]; then
    TARGET_UID="$(id -u "${TARGET_USER}")"
    TARGET_GID="$(id -g "${TARGET_USER}")"
    SUDO_USER="${TARGET_USER}" SUDO_UID="${TARGET_UID}" SUDO_GID="${TARGET_GID}" "${DST_HELPER}" on
  fi
fi

echo "[..] Verifying passwordless helper as ${TARGET_USER}..."
sudo -u "${TARGET_USER}" sudo -n "${DST_HELPER}" status --json

# Refresh optional local VPN hub rules if present so Mihomo nameserver-policy picks up 127.0.0.1:10535 immediately
TARGET_HOME="$(/usr/bin/python3 -c 'import pwd,sys; print(pwd.getpwnam(sys.argv[1]).pw_dir)' "${TARGET_USER}" 2>/dev/null || true)"
if [[ -n "${TARGET_HOME}" && -f "${TARGET_HOME}/vpn-hub/scripts/build_config.py" ]]; then
  sudo -u "${TARGET_USER}" /usr/bin/env PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin" \
    python3 "${TARGET_HOME}/vpn-hub/scripts/build_config.py" --providers-only >/dev/null 2>&1 || true
fi
echo "[OK] Setup complete!"
