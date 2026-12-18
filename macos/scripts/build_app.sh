#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MACOS_DIR_SRC="$(cd "${SCRIPT_DIR}/.." && pwd)"
APP_SRC="${MACOS_DIR_SRC}/app/main.swift"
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
  "${APP_SRC}" \
  -o "${TMP_BUILD}/VPNKillSwitch"

echo "[..] Generating native Retina AppIcon.icns..."
cat > "${TMP_BUILD}/gen_icon.swift" <<'SWIFT'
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

func renderIcon(px: Int) -> Data? {
    let rep = NSBitmapImageRep(
        bitmapDataPlanes: nil,
        pixelsWide: px,
        pixelsHigh: px,
        bitsPerSample: 8,
        samplesPerPixel: 4,
        hasAlpha: true,
        isPlanar: false,
        colorSpaceName: .deviceRGB,
        bytesPerRow: 0,
        bitsPerPixel: 0
    )!
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)

    let s = CGFloat(px)
    let margin = s * 0.08
    let rect = NSRect(x: margin, y: margin, width: s - margin * 2, height: s - margin * 2)
    let radius = (s - margin * 2) * 0.225
    let path = NSBezierPath(roundedRect: rect, xRadius: radius, yRadius: radius)

    let topColor = NSColor(calibratedRed: 0.14, green: 0.78, blue: 0.42, alpha: 1.0)
    let bottomColor = NSColor(calibratedRed: 0.06, green: 0.54, blue: 0.30, alpha: 1.0)
    NSGradient(starting: topColor, ending: bottomColor)?.draw(in: path, angle: -90)

    let symSize = s * 0.46
    let cfg = NSImage.SymbolConfiguration(pointSize: symSize, weight: .semibold)
    if let sym = NSImage(systemSymbolName: "lock.shield.fill", accessibilityDescription: nil)?
        .withSymbolConfiguration(cfg) {
        let tinted = NSImage(size: sym.size)
        tinted.lockFocus()
        NSColor.white.set()
        let r = NSRect(origin: .zero, size: sym.size)
        sym.draw(in: r)
        r.fill(using: .sourceAtop)
        tinted.unlockFocus()

        let drawRect = NSRect(
            x: (s - sym.size.width) / 2.0,
            y: (s - sym.size.height) / 2.0,
            width: sym.size.width,
            height: sym.size.height
        )
        tinted.draw(in: drawRect)
    }

    NSGraphicsContext.restoreGraphicsState()
    return rep.representation(using: .png, properties: [:])
}

for (px, name) in sizes {
    if let data = renderIcon(px: px) {
        try data.write(to: URL(fileURLWithPath: "\(outDir)/\(name)"))
    }
}
SWIFT

ICONSET="${TMP_BUILD}/AppIcon.iconset"
mkdir -p "${ICONSET}"
swift "${TMP_BUILD}/gen_icon.swift" "${ICONSET}"
iconutil -c icns "${ICONSET}" -o "${TMP_BUILD}/AppIcon.icns"

echo "[..] Packaging standalone bundle: ${APP_BUNDLE}..."
osascript -e 'tell application "VPN Kill Switch" to quit' >/dev/null 2>&1 || true
sleep 0.3

rm -rf "${APP_BUNDLE}"
mkdir -p "${MACOS_DIR}" "${RES_DIR}"
cp "${TMP_BUILD}/VPNKillSwitch" "${MACOS_DIR}/VPNKillSwitch"
chmod 755 "${MACOS_DIR}/VPNKillSwitch"
cp "${TMP_BUILD}/AppIcon.icns" "${RES_DIR}/AppIcon.icns"

# Embed self-contained CLI & privileged scripts inside the app bundle
cp "${CLI_SRC}" "${RES_DIR}/vpn-ks"
cp "${INSTALLER_SRC}" "${RES_DIR}/install_privileged.sh"
cp "${UNINSTALLER_SRC}" "${RES_DIR}/uninstall_privileged.sh"
chmod 755 "${RES_DIR}/vpn-ks" "${RES_DIR}/install_privileged.sh" "${RES_DIR}/uninstall_privileged.sh"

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
