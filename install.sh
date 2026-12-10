#!/bin/bash
# MacGuard Pro — one-step installer (avoids the Gatekeeper "could not verify" prompt)
#
# Why: apps downloaded in a browser carry a com.apple.quarantine attribute, and
# macOS shows "Apple could not verify MacGuardPro.app is free of malware" for
# any non-notarized app with that attribute. Running this script in Terminal
# (1) copies the app to /Applications and (2) removes the quarantine attribute,
# after which the app opens normally with no prompt, ever.
#
# Usage:  bash install.sh        (from the folder containing MacGuardPro.app,
#                                  e.g. a mounted DMG or an unzipped folder)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
DEST="${MGP_INSTALL_DEST:-/Applications/MacGuardPro.app}"

APP_SRC=""
for cand in "$SCRIPT_DIR/MacGuardPro.app" "$HOME/Downloads/MacGuardPro.app" "$DEST"; do
    if [ -d "$cand" ]; then APP_SRC="$cand"; break; fi
done

# Also accept an explicit path: bash install.sh /path/to/MacGuardPro.app
if [ "${1:-}" != "" ] && [ -d "$1" ]; then APP_SRC="$1"; fi

if [ -z "$APP_SRC" ]; then
    echo "MacGuardPro.app not found next to install.sh, in ~/Downloads, or in /Applications." >&2
    echo "Download MacGuardPro.dmg from https://github.com/murshed/MacGuardPro/releases and run this from the mounted disk image." >&2
    exit 1
fi

echo "Installing MacGuard Pro from: $APP_SRC"
if [ "$APP_SRC" != "$DEST" ]; then
    mkdir -p "$(dirname "$DEST")" 2>/dev/null || true
    rm -rf "$DEST" 2>/dev/null || sudo rm -rf "$DEST"
    cp -R "$APP_SRC" "$DEST" 2>/dev/null || sudo cp -R "$APP_SRC" "$DEST"
fi

# The key step: remove quarantine so Gatekeeper lets it open silently.
xattr -dr com.apple.quarantine "$DEST" 2>/dev/null || true
xattr -dr com.apple.quarantine "$APP_SRC" 2>/dev/null || true

echo "Installed: $DEST"
echo "Opening MacGuard Pro..."
open "$DEST"