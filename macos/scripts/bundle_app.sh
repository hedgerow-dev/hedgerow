#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MACOS_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
BUILD_DIR="${MACOS_DIR}/build"
APP_BUNDLE="${BUILD_DIR}/Hedgerow.app"
CONTENTS="${APP_BUNDLE}/Contents"
MACOS_BIN="${CONTENTS}/MacOS"
RESOURCES="${CONTENTS}/Resources"
INSTALL_DIR="${HOME}/Applications"
INSTALL_APP="${INSTALL_DIR}/Hedgerow.app"

cd "${MACOS_DIR}"
swift build -c release --product HedgerowApp

BIN_PATH="$(swift build -c release --product HedgerowApp --show-bin-path)/HedgerowApp"
if [[ ! -x "${BIN_PATH}" ]]; then
    echo "error: built binary not found at ${BIN_PATH}" >&2
    exit 1
fi

rm -rf "${APP_BUNDLE}"
mkdir -p "${MACOS_BIN}" "${RESOURCES}"

cp "${BIN_PATH}" "${MACOS_BIN}/HedgerowApp"
chmod 755 "${MACOS_BIN}/HedgerowApp"

cat > "${CONTENTS}/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleExecutable</key>
    <string>HedgerowApp</string>
    <key>CFBundleIdentifier</key>
    <string>dev.hedgerow.macos</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>Hedgerow</string>
    <key>CFBundleDisplayName</key>
    <string>Hedgerow</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>0.1.3</string>
    <key>CFBundleVersion</key>
    <string>1</string>
    <key>LSMinimumSystemVersion</key>
    <string>14.0</string>
    <key>LSUIElement</key>
    <true/>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSPrincipalClass</key>
    <string>NSApplication</string>
</dict>
</plist>
PLIST

codesign --force --sign - "${APP_BUNDLE}"

mkdir -p "${INSTALL_DIR}"
rm -rf "${INSTALL_APP}"
ditto "${APP_BUNDLE}" "${INSTALL_APP}"

echo "Built and installed ${INSTALL_APP}"
