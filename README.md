<div align="center">

<img src="docs/screenshots/app-icon.png" width="120" alt="MacGuard Pro app icon">

# MacGuard Pro

**The all-in-one macOS security auditor, malware scanner & system care suite**

[![Platform](https://img.shields.io/badge/platform-macOS%2014%2B-lightgrey.svg)](#requirements)
[![Swift](https://img.shields.io/badge/Swift-5.9%20%2F%206.x-orange.svg)](https://swift.org)
[![UI](https://img.shields.io/badge/UI-SwiftUI%20%2B%20AppKit-blue.svg)](#interface)
[![Version](https://img.shields.io/badge/version-1.0.3-green.svg)](#getting-started)

11 concurrent scanners · Smart Care health score · Cleanup · Protection · Performance · Applications · Space Lens · Cloud Cleanup · live Monitor & menu-bar widget

[Features](#features) · [Interface](#interface) · [Getting Started](#getting-started) · [CLI](#cli-commands) · [Architecture](#architecture) · [Testing](#testing)

</div>

---

<img src="docs/screenshots/dashboard.png" width="880" alt="MacGuard Pro dashboard — hero summary with Run Scan and Smart Care, quick-action tiles, findings statistics, severity breakdown and top scanners">

## ✨ Features

### 🛡️ Protection — 11 security scanners

Every scan runs the `SecurityScanner` implementations **concurrently** (actor + `TaskGroup`, fully cancellable) and produces rich findings with severity, category, evidence, SHA-256 and a recommended action.

| Scanner | What it catches |
|---|---|
| **FileScanner** | Suspicious executables, archives & droppers on disk |
| **ProcessInspector** | Unknown / unsigned background processes |
| **NetworkMonitor** | Unexpected listeners & exfiltration-style connections |
| **StartupInspector** | Malicious or unwanted LaunchAgents / login items |
| **CodeSigningVerifier** | Unsigned, broken or quarantined app signatures (`codesign` + `spctl`) |
| **CredentialScanner** | Leaked API keys & secrets (AWS keys, tokens…) |
| **NodeScanner** | Malicious `postinstall` scripts & dodgy npm packages |
| **PhpScanner** | Webshells & obfuscated PHP |
| **WordPressScanner** | Weak salts, PHP in uploads, suspicious plugins |
| **DockerScanner** | Docker environment risks |
| **SecurityAuditor** | System configuration weaknesses |

Scan modes: **Quick**, **Full**, **Deep** (all 11 scanners, deepest file coverage), **Developer** (7 focused scanners), **WordPress** (4 scanners) and **Custom folder** — in both the app and the CLI (`scan quick|full|deep|developer|wordpress|custom|scheduled`).

Plus a bundled **threat-signature database** (8 patterns, extendable via `signatures update <url>`) matched against every finding.

### ✨ Smart Care

One button runs the combined flow — malware scan, cleanup measurement, duplicate scan, browser caches, startup inventory and a live system snapshot — and produces a **0–100 health score** with an actionable breakdown and quick-jump buttons to each area.

### 🧹 Cleanup

- **System & app caches, logs, developer caches** (Xcode DerivedData, pip/Yarn…)
- **Broken downloads** (`.part`, `.crdownload`, `.partial`…)
- **Unused language files** (non-preferred `.lproj` localizations inside apps)
- **Leftover app data** — Application Support folders whose app no longer exists
- **Duplicate finder** — exact SHA-256 duplicates, keep one copy, trash the rest
- **My Clutter** — large (200 MB+) and long-untouched files, forgotten downloads
- **Similar images** — visually similar photos grouped by dimensions & colour
- **Browser cleanup** — Chrome, Chromium, Brave, Edge, Firefox, Safari, Arc (caches and optional history; **passwords, bookmarks and cookies are never touched**)

> _Every cleanup action first lets you **reveal the item in Finder**, and removal always moves files to the **Trash** — never a hard delete — so everything stays recoverable._

### 🚀 Performance

- **Startup / login item manager** — see every LaunchAgent/Daemon, disable user items instantly (plist moved aside; re-enable any time), review system items
- **Maintenance** — Empty Trash, Flush DNS Cache, Verify Disk (`diskutil verifyVolume`), Free Memory (`sync` + `purge` inactive RAM)
- Browser cache sizes included in system measurements

### 📦 Applications

- Full installed-app inventory (version, bundle ID, size) with live search
- **Uninstall** an app **with its leftover support files** (caches, preferences, containers → Trash)
- **Reset** a misbehaving app (caches/prefs/saved state → Trash, user content untouched)
- **Update checks** via each app's Sparkle feed (`SUFeedURL`)

### 💾 Space Lens & Cloud Cleanup

- **Space Lens** — a visual slice-and-dice map of any folder's heaviest contents; click to drill down, `Up` to climb back
- **Cloud Cleanup** — one place to inventory your **iCloud Drive, Google Drive, OneDrive & Dropbox** local folders and clear the largest synced files (to Trash)

### 📊 Monitor & menu-bar widget

Live **CPU load, memory pressure, battery, disk storage** and the **top-CPU ("troublesome") apps** — in the Monitor tab and in a **menu-bar popover** (shield icon, top-right of your screen) that refreshes every 5 seconds with Open / Quit actions.

## 🖥️ Interface

A 19-section SwiftUI sidebar app (window auto-fits ~84%×88% of your display):

**Overview · Smart Care · Cleanup · Protection · Performance · Applications · Space Lens · Cloud Cleanup · Monitor · Findings · History · Quarantine · Allowlist · Permissions · Signatures · Reports · Schedule · Settings · About**

Highlights:

- **Dashboard** — gradient hero card with your security summary and one-tap **Run Scan** / **Smart Care**, quick-action tiles, and gradient stat cards
- **Findings** — severity filtering, per-finding quarantine/allowlist, and a one-click **Clean Threats** button (quarantine-based, reversible)
- **Quarantine** — restore or permanently delete quarantined files
- **Native menus & shortcuts** — *About ⌘,*, *Hide ⌘H*, *Quit ⌘Q*, *Minimize ⌘M*, *Close ⌘W*; **⌘⇧↩** Run Scan · **⌘E** Export · **⌘R** Reload
- **About** — version info, app statistics, an **Errors & Diagnostics** log you can copy/save and share, and a rich developer profile card

<sub>Post-scan cleaning is quarantine-based (reversible), never permanent deletion from Findings.</sub>

## 🚀 Getting Started

### Requirements

- macOS 14 or later
- [Swift](https://swift.org) 5.9+ toolchain (Xcode or Command Line Tools) — the package is Swift Package Manager based, no Xcode project needed

### Build & run from source

```bash
git clone https://github.com/murshed/MacGuardPro.git
cd MacGuardPro
swift build                                   # library + CLI + verify tool
./.build/out/Products/Debug/MacGuardProCLI ui # launch the app
```

### Build the distributable app bundle

```bash
bash scripts/make-app.sh release              # → MacGuardPro.app + MacGuardPro.dmg (ad-hoc signed, hardened runtime, MGP icon)
# (the script also embeds install.sh + README.txt in the DMG — see the Gatekeeper note below)
ditto -c -k --sequesterRsrc --keepParent MacGuardPro.app MacGuardPro.zip
```

> **Gatekeeper note (important):** this build is ad-hoc signed, not Apple-notarized yet, so macOS flags **browser-downloaded** copies with *“Apple could not verify MacGuardPro.app is free of malware”*. That prompt is Apple's quarantine check — it appears for any non-notarized downloaded app. Install **without any prompt** using the included installer (30 seconds, one Terminal line):
>
> ```bash
> # Option A — from the mounted DMG (or unzipped folder containing the app):
> bash install.sh
> # Option B — curl never attaches quarantine, so nothing to clear:
> curl -L https://github.com/murshed/MacGuardPro/releases/latest/download/MacGuardPro.zip -o /tmp/MGP.zip && ditto -x -k /tmp/MGP.zip /tmp/mgp && cp -R /tmp/mgp/MacGuardPro.app /Applications/ && open /Applications/MacGuardPro.app
> ```
>
> `install.sh` copies the app to `/Applications`, removes the quarantine flag (`xattr -dr com.apple.quarantine`), and opens it — afterwards it launches silently, forever. Already downloaded a copy and stuck at the prompt? Run `xattr -dr com.apple.quarantine /Applications/MacGuardPro.app` once in Terminal (or from wherever the app sits) and open it normally. The permanent zero-step fix — Developer ID signing + Apple notarization via `scripts/notarize.sh` — is wired and ready; it activates as soon as a Developer ID certificate is enrolled.

### First launch — Full Disk Access

For complete scans, grant Full Disk Access: **System Settings → Privacy & Security → Full Disk Access** → enable the MacGuardPro binary/app, then relaunch. The in-app **Permissions** tab shows the current status and what each scan path can read. See [PERMISSIONS.md](PERMISSIONS.md).

## 🔧 CLI Commands

| Command | Description |
|---|---|
| `scan [mode] [path]` | Run a scan (`quick\|full\|deep\|developer\|wordpress\|custom\|scheduled`), persist findings, write JSON/CSV/PDF reports |
| `ui` | Launch the SwiftUI interface |
| `export [json\|csv\|pdf]` | Export persisted findings (default: all three) |
| `history` | List past scan sessions |
| `permissions` | Full Disk Access heuristic + per-path readability |
| `allowlist add\|remove\|check\|add-hash\|check-hash` | Manage path / SHA-256 allowlist |
| `quarantine [add\|restore\|delete\|findings]` | Manage quarantined files; `quarantine findings [severity] [apply]` bulk-quarantines recommended findings (dry-run unless `apply`) |
| `signatures [update <url>]` | Match bundled/downloaded threat signatures against findings |
| `watch [seconds]` | Live FSEvents watcher (`/tmp`, `~/Library/LaunchAgents`) |
| `schedule <seconds> [mode]` / `install-schedule` | In-process timed scans / write a daily 02:00 LaunchAgent |
| `settings list\|get\|set\|delete` | Key-value settings (incl. `scan.excludePaths` — honored by every scan) |
| `help` | Show usage |

```bash
MacGuardProCLI scan deep                     # deep scan + reports in the current folder
MacGuardProCLI scan custom ~/Downloads       # FileScanner on one folder
MacGuardProCLI export pdf                    # graphical PDF report only
MacGuardProCLI settings set scan.excludePaths "~/node_modules,~/Library/Caches"
```

Reports land in the current directory (`macguard-report.json/.csv/.pdf`); the UI exports to `~/Downloads/MacGuardProReports/`.

## 🏗️ Architecture

```mermaid
flowchart LR
    UI["SwiftUI App<br/>(19 tabs + menu bar)"] --> VM["MacGuardViewModel<br/>@MainActor ObservableObject"]
    CLI["MacGuardProCLI<br/>Commands"] --> COORD
    VM --> COORD["ScanCoordinator (actor)<br/>TaskGroup · allowlist · exclusions"]
    COORD --> SCANNERS["11 × SecurityScanner"]
    SCANNERS --> FINDINGS["ScanFinding"]
    FINDINGS --> STORE["PersistenceManager<br/>JSON store (Codable)"]
    STORE --> REPORTS["ReportExporter<br/>JSON · CSV · PDFKit"]
    STORE -.-> QUAR["Quarantine<br/>(reversible)"]
    VM --> SERVICES["Services: Cleanup · Duplicates ·<br/>Apps · Space · Cloud · Monitor · Smart Care"]
```

- **Protocol-driven** — `SecurityScanner`: `id`, `displayName`, `scan(context:) async throws -> [ScanFinding]`; `ScanCoordinator` actor runs them concurrently with allowlist marking (path prefix / SHA-256) and exclusion filtering
- **Data model** — `ThreatSeverity` (Comparable, semantic ordering), `ThreatCategory`, `RecommendedAction`, `ScanMode`, `ScanContext`
- **Persistence** — plain `Codable` records in `~/Library/Application Support/MacGuardPro/` (`findings.json`, sessions, quarantine, allowlist, settings, signatures) — synchronous atomic saves so short-lived CLI runs never lose data
- **Safety first** — cleanup/uninstall/duplicate removal moves items to Trash; quarantine is a reversible move with restore; system startup items are review-only

## 🗂️ Project Structure

```
MacGuardPro/
├── Package.swift                  # SPM: library + CLI + verify tool (macOS 14+)
├── install.sh                     # one-step installer (clears quarantine — no Gatekeeper prompt)
├── MacGuardProCLI/
│   ├── main.swift                 # CLI commands (scan, export, quarantine, …)
│   └── UI.swift                   # SwiftUI app — 19 tabs, menus, shortcuts, menu-bar monitor
├── MacGuardPro/                   # library target
│   ├── Core/
│   │   ├── Models/                # ScanFinding, enums, ScanMode, HashHelper
│   │   ├── Protocol/              # SecurityScanner
│   │   ├── Coordinator/           # ScanCoordinator actor
│   │   ├── Scanners/              # the 11 scanners
│   │   ├── Services/              # Cleanup, Duplicates, Clutter, Browsers,
│   │   │                          # Startup, Apps, Maintenance, Cloud,
│   │   │                          # Space Lens, System Monitor, Smart Care
│   │   ├── Persistence/           # PersistenceManager + records
│   │   ├── Permissions/           # PermissionManager (TCC / FDA)
│   │   ├── ReportExporter.swift   # JSON / CSV / PDF reports
│   │   ├── SignatureDatabase.swift
│   │   ├── ScanScheduler.swift    # LaunchAgent scheduling
│   │   ├── FSEventsMonitor.swift  # live file watching
│   │   └── DeveloperInfo.swift    # About-tab developer profile data
│   └── Resources/                 # bundled signatures, developer photo
├── Tests/
│   ├── MacGuardProVerify/         # 70 behavioral checks (executable)
│   └── MacGuardProTests/          # SimpleTests.swift source checks
└── scripts/                       # make-app.sh (app + DMG), make-icon, notarize.sh, entitlements
```

## ✅ Testing

```bash
swift build
./.build/out/Products/Debug/MacGuardProVerify        # 70 checks: signatures, CSV/PDF, coordinator
                                                   # allowlist/exclusions, scanner fixtures (self-cleaning),
                                                   # cleanup/duplicates/space/apps/monitor/Smart Care…
swift Tests/MacGuardProTests/SimpleTests.swift       # API/source checks
```

_(XCTest can't resolve in a CommandLineTools-only toolchain, hence the plain-executable behavioral suite — every scanner fixture cleans up after itself.)_

## 📄 Documentation & Data

| Doc | Contents |
|---|---|
| [PERMISSIONS.md](PERMISSIONS.md) | Full Disk Access & TCC grants |
| [PRIVACY.md](PRIVACY.md) | What data is collected and where it stays |
| [LIMITATIONS.md](LIMITATIONS.md) | Known limitations (non-sandboxed design, FSEvents vs Endpoint Security…) |
| [ROADMAP.md](ROADMAP.md) | Development roadmap & phase history |
| [RELEASING.md](RELEASING.md) | Release checklist — version bumps, README + screenshot refresh, tagging |

**Your data lives at** `~/Library/Application Support/MacGuardPro/` — findings, sessions, quarantine records, allowlist, settings and downloaded signature feeds. Nothing is uploaded anywhere; the only network calls are the ones you trigger (signature feed updates, Sparkle update checks).

---

<div align="center">

<img src="MacGuardPro/Resources/Developer/fahim-murshed.jpg" width="120" alt="Fahim Murshid">

### Fahim Murshid
*Turning Ideas into Intelligent Web Experiences* — WordPress · AI · Full-Stack Development

🏆 10+ Years Experience (since 2014) · 100+ Projects · 5.0 Client Rating

[Website](https://fahimm.com/) · [Contact](https://fahimm.com/contact) · [LinkedIn](https://www.linkedin.com/in/fahimmurshid/) · [GitHub](https://github.com/murshed) · [WordPress.org](https://profiles.wordpress.org/fahimmurshed/) · [X](https://x.com/wpfahim)

© 2026 Fahim Murshid · Built with Swift & SwiftUI on macOS

</div>