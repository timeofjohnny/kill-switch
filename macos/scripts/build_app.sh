#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MACOS_DIR_SRC="$(cd "${SCRIPT_DIR}/.." && pwd)"
APP_SRC="${MACOS_DIR_SRC}/app/main.swift"
ICON_SRC="${MACOS_DIR_SRC}/app/IconRenderer.swift"
DNS_SRC="${MACOS_DIR_SRC}/dns/main.swift"
CLI_SRC="${MACOS_DIR_SRC}/cli/vpn-ks"
INSTALLER_SRC="${SCRIPT_DIR}/install_privileged.sh"
UNINSTALLER_SRC="${SCRIPT_DIR}/uninstall_privileged.sh"

APP_NAME="VPN Kill Switch"
APP_BUNDLE="${1:-/Applications/${APP_NAME}.app}"
CONTENTS="${APP_BUNDLE}/Contents"
MACOS_DIR="${CONTENTS}/MacOS"
RES_DIR="${CONTENTS}/Resources"

TMP_BUILD="$(mktemp -d "${TMPDIR:-/tmp}/kill-switch-build.XXXXXX")"
trap 'rm -rf "${TMP_BUILD}"' EXIT

if ! command -v swiftc >/dev/null 2>&1; then
  echo "[ERR] swiftc not found. Install Xcode Command Line Tools: xcode-select --install" >&2
  exit 1
fi

echo "[..] Compiling ${APP_NAME}..."
swiftc -O -swift-version 5 \
  -framework AppKit -framework SwiftUI \
  "${ICON_SRC}" "${APP_SRC}" \
  -o "${TMP_BUILD}/VPNKillSwitch"

echo "[..] Compiling vpn-ks-dns (local DNS-to-pf bridge)..."
swiftc -O -swift-version 5 \
  "${DNS_SRC}" \
  -o "${TMP_BUILD}/vpn-ks-dns"

echo "[..] Generating Liquid Glass Retina AppIcon.icns..."
cat > "${TMP_BUILD}/main.swift" <<'SWIFT'
import AppKit

let outDir = CommandLine.arguments[1]
let sizes: [(Int, String)] = [
    (16, "icon_16x16.png"),
    (32, "icon_16x16@2x.png"),
    (32, "icon_32x32.png"),
    (64, "icon_32x32@2x.png"),
    (128, "icon_128x128.png"),
    (256, "icon_128x128@2x.png"),
    (256, "icon_256x256.png"),
    (512, "icon_256x256@2x.png"),
    (512, "icon_512x512.png"),
    (1024, "icon_512x512@2x.png"),
]

for (px, name) in sizes {
    let img = makeAppIconImage(state: .on, pixels: px)
    if let rep = img.representations.first as? NSBitmapImageRep,
       let data = rep.representation(using: .png, properties: [:]) {
        try data.write(to: URL(fileURLWithPath: "\(outDir)/\(name)"))
    }
}
SWIFT

ICONSET="${TMP_BUILD}/AppIcon.iconset"
mkdir -p "${ICONSET}"
swiftc -O -swift-version 5 -framework AppKit "${ICON_SRC}" "${TMP_BUILD}/main.swift" -o "${TMP_BUILD}/gen_icon"
"${TMP_BUILD}/gen_icon" "${ICONSET}"
iconutil -c icns "${ICONSET}" -o "${TMP_BUILD}/AppIcon.icns"

echo "[..] Packaging standalone bundle: ${APP_BUNDLE}..."
osascript -e 'tell application "VPN Kill Switch" to quit' >/dev/null 2>&1 || true
sleep 0.3

rm -rf "${APP_BUNDLE}"
mkdir -p "${MACOS_DIR}" "${RES_DIR}"
cp "${TMP_BUILD}/VPNKillSwitch" "${MACOS_DIR}/VPNKillSwitch"
chmod 755 "${MACOS_DIR}/VPNKillSwitch"
cp "${TMP_BUILD}/AppIcon.icns" "${RES_DIR}/AppIcon.icns"

# Embed self-contained CLI, DNS-to-pf bridge, and privileged scripts inside the app bundle
cp "${CLI_SRC}" "${RES_DIR}/vpn-ks"
cp "${TMP_BUILD}/vpn-ks-dns" "${RES_DIR}/vpn-ks-dns"
cp "${INSTALLER_SRC}" "${RES_DIR}/install_privileged.sh"
cp "${UNINSTALLER_SRC}" "${RES_DIR}/uninstall_privileged.sh"
chmod 755 "${RES_DIR}/vpn-ks" "${RES_DIR}/vpn-ks-dns" "${RES_DIR}/install_privileged.sh" "${RES_DIR}/uninstall_privileged.sh"

cat > "${CONTENTS}/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleName</key>
    <string>VPN Kill Switch</string>
    <key>CFBundleDisplayName</key>
    <string>VPN Kill Switch</string>
    <key>CFBundleIdentifier</key>
    <string>com.killswitch.vpn.ui</string>
    <key>CFBundleVersion</key>
    <string>1</string>
    <key>CFBundleShortVersionString</key>
    <string>1.0.0</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleExecutable</key>
    <string>VPNKillSwitch</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>LSMinimumSystemVersion</key>
    <string>13.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSSupportsAutomaticGraphicsSwitching</key>
    <true/>
</dict>
</plist>
PLIST

codesign --force --deep --sign - "${APP_BUNDLE}" >/dev/null 2>&1 || true
echo "[OK] Built standalone app: ${APP_BUNDLE}"
