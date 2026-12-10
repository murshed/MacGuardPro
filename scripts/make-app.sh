#!/bin/bash
# Assemble MacGuardPro.app from the SPM build products:
# - Contents/MacOS/MacGuardProCLI (the CLI binary)
# - Contents/Resources/MacGuardPro_MacGuardPro.bundle (SPM resources;
#   Bundle.module finds it via the app main bundle's Resources directory)
# - Contents/MacOS/MacGuardPro (wrapper script; double-clicking the app
#   opens the SwiftUI interface via the cli ui subcommand)
# - Contents/Info.plist + hardened-runtime ad-hoc codesign
# Usage: scripts/make-app.sh [debug|release]
set -euo pipefail
cd "$(dirname "$0")/.."

CONFIG=debug
if [ $# -ge 1 ]; then CONFIG=$1; fi
case "$CONFIG" in
  debug) PRODUCTS=.build/out/Products/Debug ;;
  release) PRODUCTS=.build/out/Products/Release ;;
  *) echo "usage: make-app.sh [debug|release]" >&2; exit 1 ;;
esac

swift build -c "$CONFIG"

APP=MacGuardPro.app
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"

cp "$PRODUCTS/MacGuardProCLI" "$APP/Contents/MacOS/MacGuardProCLI"
cp -R "$PRODUCTS/MacGuardPro_MacGuardPro.bundle" "$APP/Contents/Resources/MacGuardPro_MacGuardPro.bundle"

# App icon (generate with: swift scripts/make-icon.swift <dir> && iconutil -c icns <dir> -o scripts/MacGuardPro.icns)
if [ -f scripts/MacGuardPro.icns ]; then
  cp scripts/MacGuardPro.icns "$APP/Contents/Resources/MacGuardPro.icns"
fi

cat > "$APP/Contents/MacOS/MacGuardPro" << 'WRAPPER_EOF'
#!/bin/sh
DIR=$(dirname "$0")
exec "$DIR/MacGuardProCLI" ui "$@"
WRAPPER_EOF
chmod +x "$APP/Contents/MacOS/MacGuardPro"

cat > "$APP/Contents/Info.plist" << 'PLIST_EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleExecutable</key>
    <string>MacGuardPro</string>
    <key>CFBundleIconFile</key>
    <string>MacGuardPro</string>
    <key>CFBundleIdentifier</key>
    <string>com.macguardpro.app</string>
    <key>CFBundleName</key>
    <string>MacGuard Pro</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>1.0.3</string>
    <key>CFBundleVersion</key>
    <string>1</string>
    <key>LSMinimumSystemVersion</key>
    <string>14.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSPrincipalClass</key>
    <string>NSApplication</string>
</dict>
</plist>
PLIST_EOF

cp scripts/MacGuardPro.entitlements "$APP/Contents/Resources/MacGuardPro.entitlements"
# Strip quarantine/extended attributes so the shipped bundle starts clean.
# (Quarantine is what triggers the Gatekeeper "could not verify" prompt on
# downloaded copies; the DMG below additionally avoids quarantine propagation.)
xattr -cr "$APP" 2>/dev/null || true
codesign --force --deep --sign - --options runtime --timestamp=none \
    --entitlements scripts/MacGuardPro.entitlements "$APP"
codesign --verify --deep --strict "$APP"

echo "Built $APP"
echo "Launch the UI:  $APP/Contents/MacOS/MacGuardPro"
echo "CLI directly:   $APP/Contents/MacOS/MacGuardProCLI help"

# DMG is the preferred download: macOS propagates quarantine from a downloaded
# ZIP to the extracted app (Gatekeeper prompt), but NOT from a mounted DMG to
# an app dragged out of it — so the DMG copy opens with no prompt at all.
echo "Creating MacGuardPro.dmg ..."
STAGE=$(mktemp -d)
cp -R "$APP" "$STAGE/"
ln -s /Applications "$STAGE/Applications"
cp install.sh "$STAGE/" 2>/dev/null || true
cp DMGREADME.txt "$STAGE/README.txt" 2>/dev/null || true
rm -f MacGuardPro.dmg
hdiutil create -volname "MacGuard Pro" -srcfolder "$STAGE" -ov -format UDZO MacGuardPro.dmg >/dev/null
rm -rf "$STAGE"
echo "DMG:              MacGuardPro.dmg (preferred download)"
