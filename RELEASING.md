# Releasing MacGuard Pro

Checklist for every release — the README (version badge, dashboard screenshot, feature/test counts) is updated **with** each release, never as an afterthought. No step is optional.

## 1. Bump the version (all four spots)

- `MacGuardProCLI/UI.swift` — About diagnostics `"Version: X.Y.Z"`
- `MacGuardProCLI/UI.swift` — About tab `Text("Version X.Y.Z")`
- `scripts/make-app.sh` — Info.plist `CFBundleShortVersionString`
- `README.md` — version badge `version-X.Y.Z-green`

## 2. Build & test

```bash
swift build
./.build/out/Products/Debug/MacGuardProVerify        # all checks PASS
swift Tests/MacGuardProTests/SimpleTests.swift       # all PASS
```

## 3. Build release artifacts

```bash
bash scripts/make-app.sh release                     # MacGuardPro.app + MacGuardPro.dmg (install.sh embedded)
ditto -c -k --sequesterRsrc --keepParent MacGuardPro.app MacGuardPro.zip
shasum -a 256 MacGuardPro.dmg | awk '{print $1"  MacGuardPro.dmg"}' > MacGuardPro.dmg.sha256
shasum -a 256 MacGuardPro.zip | awk '{print $1"  MacGuardPro.zip"}' > MacGuardPro.zip.sha256
shasum -a 256 -c MacGuardPro.dmg.sha256 MacGuardPro.zip.sha256   # must say OK
./MacGuardPro.app/Contents/MacOS/MacGuardProCLI help             # smoke test
```

Never reuse checksum files from a previous build — always regenerate.

## 4. Refresh the README screenshot

Quit any running instance (`tell application id "com.macguardpro.app" to quit`), launch the fresh bundle, and capture the Overview window (default tab) before touching anything else, e.g.:

```bash
open MacGuardPro.app
# find the window id (owner MacGuardPro, layer 0) via a CGWindowList script, then:
screencapture -l <windowid> docs/screenshots/dashboard.png
```

Verify the capture visually (new dashboard, readable buttons) before committing. Also update `docs/screenshots/app-icon.png` only if the icon changed (`swift scripts/make-icon.swift <dir> && iconutil -c icns`).

## 5. Update README.md content

- Version badge (step 1)
- Dashboard screenshot (step 4)
- Feature/interface/CLI changes from this release
- Test counts (`MacGuardProVerify` check total, in Testing + Project Structure)
- Gatekeeper note keeps using `releases/latest/download/...` (self-updating — do not hardcode a version)

## 6. Commit, tag, publish

```bash
git add -A && git commit -m "Release X.Y.Z: <summary>"
git push origin main
git tag vX.Y.Z && git push origin vX.Y.Z
```

Create the GitHub release for the tag with notes (what changed, install steps), attaching **MacGuardPro.dmg**, **MacGuardPro.zip**, **install.sh**, **MacGuardPro.dmg.sha256**, **MacGuardPro.zip.sha256**. Then verify via the API that `releases/latest` is the new tag with all five assets, and share the release URL.