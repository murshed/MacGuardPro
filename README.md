# MacGuard Pro

**macOS malware scanner, security auditor, and system protection app**
Built with **Swift/SwiftUI/SwiftData-inspired design**, delivered as a Swift Package Manager (`Package.swift`) project.

## Overview

- **Protocol-driven**: `SecurityScanner` protocol with `id`, `displayName`, `func scan(context: ScanContext) async throws -> [ScanFinding]`.
- **Concurrency**: async/await, `TaskGroup`, cancellable scans.
- **Data model**:
  - `ScanFinding` struct (id/UUID, scannerID, severity, category, title, detail, filePath, sha256, processID, evidence, recommendedAction, timestamp, isAllowlisted).
  - Enums: `ThreatSeverity`, `ThreatCategory`, `RecommendedAction`.
- **Persistence**: JSON-based persistence via `PersistenceManager` (plain `Codable` classes `ScanFindingRecord`, `QuarantineRecord`, `ScanSession`, `AllowlistEntry`, `AppSettings`).
- **Entitlements**: non-sandboxed hardened runtime; Full Disk Access via TCC (user grant); Endpoint Security stretch goal (FSEvents fallback).

## Project Structure

```
MacGuardPro/
├── Package.swift          # SPM manifest (library + CLI executable)
├── MacGuardProCLI/main.swift   # CLI entry point
├── Core/
│   ├── Models/
│   │   ├── ScanFinding.swift
│   │   ├── ThreatSeverity.swift
│   │   ├── ThreatCategory.swift
│   │   ├── RecommendedAction.swift
│   │   ├── ScanMode.swift
│   │   └── HashHelper.swift
│   ├── Protocol/
│   │   └── SecurityScanner.swift
│   ├── Coordinator/
│   │   └── ScanCoordinator.swift
│   ├── Persistence/
│   │   ├── PersistenceManager.swift
│   │   └── SwiftDataModels.swift
│   ├── Scanners/
│   │   ├── FileScanner.swift
│   │   ├── StartupInspector.swift
│   │   ├── ProcessInspector.swift
│   │   ├── CodeSigningVerifier.swift
│   │   ├── CredentialScanner.swift
│   │   ├── NodeScanner.swift
│   │   ├── PhpScanner.swift
│   │   ├── WordPressScanner.swift
│   │   ├── DockerScanner.swift
│   │   ├── NetworkMonitor.swift
│   │   └── SecurityAuditor.swift
│   ├── Permissions/
│   │   └── PermissionManager.swift
│   ├── ReportExporter.swift       # JSON / CSV export of findings
│   ├── SignatureDatabase.swift    # Threat-intel signatures (JSON files)
│   ├── ScanScheduler.swift        # Scheduled scans via LaunchAgent
│   ├── FSEventsMonitor.swift      # Real-time file system monitoring
│   └── Resources/
│       └── Signatures/            # threat-intel signature JSON files
```

## Build & Run

```bash
cd /Users/fahim/Downloads/macGuardPro
swift build   # produces the MacGuardPro library and the MacGuardProCLI executable
./.build/out/Products/Debug/MacGuardProCLI   # runs a quick scan, persists findings, writes macguard-report.json/.csv in the current directory
```

The CLI runs a scan using all 11 built-in scanners concurrently (mode selectable: `scan quick|full|deep|developer|wordpress|custom <path>|scheduled`; default `quick`. `quick`/`full`/`scheduled` run all 11 scanners; `developer` and `wordpress` run focused subsets; `custom` runs only `FileScanner` on the given path), marks findings covered by the allowlist (exact path, directory prefix, or SHA-256 via `allowlist add-hash <sha256>`) as allowlisted, persists findings + session to `~/Library/Application Support/MacGuardPro/`, and writes `macguard-report.json`, `.csv`, and `.pdf` to the current directory. `MacGuardProCLI signatures` loads the bundled threat-intel signatures (8 patterns in `MacGuardPro/Resources/Signatures/`) and matches them against persisted findings. A full quick scan takes a few minutes on a typical machine (`FileScanner` SHA-256-hashes `/Applications`; `CodeSigningVerifier` runs `codesign` + `spctl --assess` per app).

## Features

- **Scanning**: `ScanCoordinator` actor uses `withTaskGroup` to run multiple `SecurityScanner` implementations concurrently; each scan is cancellable.
- **Findings**: `ScanFinding` records UUID id, scannerID, severity, category, title, detail, file path, SHA‑256 hash, process ID, evidence, recommended action, timestamp, and allowlist status.
- **Persistence**: Findings written to JSON files under `Application Support/MacGuardPro/` via `PersistenceManager`.
- **Quarantine engine**: Files moved to `quarantined/` directory, recorded in `quarantine.json`.
- **Allowlist management**: Users can add paths/hashes to prevent scanning/flagging via `AllowlistEntry`.
- **Report export**: `ReportExporter.export(_:format:)` → JSON, CSV, or PDF. CLI: `MacGuardProCLI scan` writes all three; `export [json|csv|pdf]` writes only the requested format; plus `history`, `allowlist`, `quarantine`, `watch`, `install-schedule`, `schedule`, `quarantine findings`, `signatures` (+ `update <url>`), `permissions`, `ui` subcommands (`MacGuardProCLI help`). Key-value settings are managed with `settings list|get|set|delete`; the `scan.excludePaths` key (comma-separated paths) is honored by all scans (FileScanner skips excluded subtrees; the coordinator drops findings under excluded paths).
- **Threat intelligence**: `SignatureDatabase` loads `Signature` objects from JSON (8 bundled patterns); `matches(_:)` returns signatures whose pattern appears in a finding's title, file path, or evidence (category/severity are descriptive metadata, not match triggers).
- **Scheduled scans**: `ScanScheduler` runs periodic scans via `DispatchSourceTimer`; `writeLaunchAgent(plistPath:)` writes a LaunchAgent plist.
- **Endpoint security**: `FSEventsMonitor` watches real-time file system changes (stretch goal).
- **Permissions**: Full Disk Access via TCC (user grant), endpoint security via FSEvents (stretch goal).
- **Smart Care**: one-flow health run — malware scan + cleanup measurement + duplicate scan + browser caches + startup + system snapshot, producing a 0-100 health score.
- **Cleanup**: system/app/developer caches, logs, broken (.part/.crdownload) downloads, unused language (.lproj) folders and leftover Application Support data; items are revealed in Finder or moved reversibly to Trash. Includes exact-duplicate finder (SHA-256), similar-image grouping, large/old "My Clutter" files and browser cache/history cleaning (Chrome/Chromium/Brave/Edge/Firefox/Safari/Arc; passwords/bookmarks/cookies untouched).
- **Protection (Moonlock-style)**: Quick / Normal / Deep scan modes (Deep = all 11 scanners incl. credential/process/network), privacy shortcuts to browser-trace clearing and permissions.
- **Performance**: startup/login item manager (disable user items reversibly, re-enable any time), maintenance actions — empty Trash, flush DNS cache, verify disk, purge inactive memory.
- **Applications**: installed-app inventory, uninstall with leftover support files (to Trash), app reset (caches/prefs to Trash), Sparkle-feed update checks.
- **Space Lens**: slice-and-dice visual size map of any folder with click-to-drill-down.
- **Cloud Cleanup**: iCloud Drive / Google Drive / OneDrive / Dropbox local folders inventory and largest-file clearing (to Trash).
- **Monitor + menu bar**: live CPU load, memory pressure, battery and storage, top-CPU apps; a menu-bar status item (shield icon) shows the same stats in a popover with Open/Quit. Native app menu (About ⌘,, Hide ⌘H, Quit ⌘Q) plus shortcuts ⌘⇧↩ Run Scan, ⌘E Export, ⌘R Reload; the About tab has an error log with copy/save diagnostics sharing.

## Documentation

- [PERMISSIONS.md](PERMISSIONS.md) – full permission grants (Full Disk Access via TCC, Endpoint Security).
- [PRIVACY.md](PRIVACY.md) – data handling and user privacy.
- [LIMITATIONS.md](LIMITATIONS.md) – known limitations (no native SwiftData, FSEvents fallback, sandbox restrictions).
- [ROADMAP.md](ROADMAP.md) – phased roadmap (quarantine engine, allowlist, report export, scheduled scans, FSEvents monitoring).

## Phase Status

| Phase | Status |
|------|--------|
| Data model, persistence, protocol, coordinator | ✅ Compiled |
| Scanner modules (File, Startup, Process, CodeSign, Credential, Node, PHP, WordPress, Docker, Network, SecurityAuditor) | ✅ Compiled |
| Report exporter (JSON/CSV), signature database | ✅ Compiled |
| FSEvents monitoring, scheduled scans | ✅ Compiled |
| CLI entry point | ✅ Working |
| Plain-assert test scripts | ✅ Written under `Tests/MacGuardProTests/` |

## Known Blockers (resolved)

- Duplicate `init()` in `PersistenceManager` → replaced with JSON-file based manager.
- Tuple return syntax errors → removed where possible.
- `URL(fileURLPath:)` → `URL(filePath:)`.
- Missing `import CryptoKit` in scanners → added.
- `match` keyword → replaced with `if let patternRange = content.range(...)`.
- `max` over enum requiring `Comparable` → made `ThreatSeverity` conform to `Comparable`.
- Internal enums used as public API parameters → promoted to `public`.
- Public-private(type) mismatches across model/public boundary → resolved.
- XCTest dependency cannot be resolved → tests use plain `assert`-based Swift scripts.

## Future Work

1. Implement real `NavigationSplitView` sidebar (13 items) — a working sidebar UI (`MacGuardProCLI ui`) now exists as the base.
2. ✅ Findings are wired from `ScanCoordinator` through persistence into the sidebar UI (Overview stats, Findings list with actions, History).
3. ✅ Graphical PDF layouts via PDFKit (title band, severity chips, paginated finding blocks) in `export pdf`; `scripts/make-app.sh` builds a dev `MacGuardPro.app`. (Quarantine/allowlist management is wired into both the CLI and the SwiftUI `ui`.)
4. ✅ FSEvents file monitoring ships (library + CLI `watch`); full Endpoint Security framework authorization policies remain future work.
5. ✅ Behavioral checks via `MacGuardProVerify` (`.build/out/Products/Debug/MacGuardProVerify`: signature merge/dedupe, CSV escaping, coordinator allowlist marking) plus the `SimpleTests.swift` source checks. Remaining: per-scanner fixture tests.
6. Deepen scanner coverage as stretch work (Docker image/vulnerability checks, network port baselining); the core Node/PHP/Credential/WordPress scanners are implemented and fixture-tested in `MacGuardProVerify`.

-- Last updated: 2026-12-10