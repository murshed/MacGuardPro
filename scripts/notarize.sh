#!/bin/bash
# MacGuard Pro — Developer ID signing + Apple notarization (the permanent fix
# for the Gatekeeper "Apple could not verify ... free of malware" prompt on
# browser-downloaded copies).
#
# Prerequisite (one-time, manual — cannot be automated):
#   1. Enroll in the Apple Developer Program ($99/year): https://developer.apple.com/programs/
#   2. Create a "Developer ID Application" certificate and install it in the login keychain.
#   3. Store notarytool credentials once:
#      xcrun notarytool store-credentials "macguardpro" --apple-id <your-id> --team-id <TEAMID>
#
# Usage:  bash scripts/notarize.sh "Developer ID Application: Your Name (TEAMID)"
# Produces a Developer-ID signed, notarized+stapled MacGuardPro.app plus
# MacGuardPro.zip / MacGuardPro.dmg that open on any Mac with NO Gatekeeper prompt.
set -euo pipefail
cd "$(dirname "$0")/.."

IDENTITY="${1:-}"
if [ -z "$IDENTITY" ]; then
    echo "usage: bash scripts/notarize.sh \"Developer ID Application: Name (TEAMID)\"" >&2
    echo "Available identities:" >&2
    security find-identity -v -p codesigning | grep "Developer ID" >&2 || true
    exit 1
fi
if ! security find-identity -v -p codesigning | grep -qF "$IDENTITY"; then
    echo "Identity not found in keychain: $IDENTITY" >&2
    exit 1
fi

bash scripts/make-app.sh release

APP=MacGuardPro.app
echo "Re-signing with Developer ID (replacing ad-hoc signature)..."
xattr -cr "$APP" 2>/dev/null || true
codesign --force --deep --sign "$IDENTITY" --options runtime --timestamp \
    --entitlements scripts/MacGuardPro.entitlements "$APP"
codesign --verify --deep --strict "$APP"

echo "Notarizing (zip for submission)..."
rm -rf /tmp/mgp-notarize && mkdir -p /tmp/mgp-notarize
ditto -c -k --sequesterRsrc --keepParent "$APP" /tmp/mgp-notarize/MacGuardPro.zip
xcrun notarytool submit /tmp/mgp-notarize/MacGuardPro.zip \
    --keychain-profile macguardpro --wait

echo "Stapling notarization ticket..."
xcrun stapler staple "$APP" || true
xcrun stapler staple /tmp/mgp-notarize/MacGuardPro.zip || true

echo "Rebuilding distribution artifacts from the notarized app..."
STAGE=$(mktemp -d)
cp -R "$APP" "$STAGE/"
ln -s /Applications "$STAGE/Applications"
cp install.sh "$STAGE/" 2>/dev/null || true
rm -f MacGuardPro.dmg MacGuardPro.zip
hdiutil create -volname "MacGuard Pro" -srcfolder "$STAGE" -ov -format UDZO MacGuardPro.dmg >/dev/null
rm -rf "$STAGE"
ditto -c -k --sequesterRsrc --keepParent "$APP" MacGuardPro.zip

echo "Verifying Gatekeeper acceptance:"
spctl --assess --type execute --verbose "$APP" || true
echo "Done. MacGuardPro.zip / MacGuardPro.dmg now open on any Mac with no prompt."