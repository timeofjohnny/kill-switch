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
DST_BIN="/usr/local/bin/vpn-ks"
SUDOERS_FILE="/etc/sudoers.d/kill-switch"

mkdir -p /usr/local/libexec /usr/local/bin
install -o root -g wheel -m 755 "${SRC_SCRIPT}" "${DST_HELPER}"
ln -sf "${DST_HELPER}" "${DST_BIN}"
echo "[OK] Installed root-owned helper: ${DST_HELPER} (+ symlink ${DST_BIN})"

TMP_SUDOERS="$(mktemp /tmp/kill-switch-sudoers.XXXXXX)"
trap 'rm -f "${TMP_SUDOERS}"' EXIT

cat > "${TMP_SUDOERS}" <<EOF
# VPN Kill Switch — strictly scoped passwordless access to root-owned helper only
${TARGET_USER} ALL=(root) NOPASSWD: ${DST_HELPER} on, ${DST_HELPER} off, ${DST_HELPER} status, ${DST_HELPER} status --json, ${DST_HELPER} sync, ${DST_HELPER} direct-sync, ${DST_HELPER} boot-enable, ${DST_HELPER} boot-disable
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
echo "[OK] Setup complete!"
