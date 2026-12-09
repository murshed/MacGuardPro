# ROADMAP

## Phase 1–4 (Foundation — Complete)

- **Data model**: `ScanFinding`, enums `ThreatSeverity`, `ThreatCategory`, `RecommendedAction`.
- **Persistence**: plain Codable classes (`ScanFindingRecord`, `QuarantineRecord`, `ScanSession`, `AllowlistEntry`, `AppSettings`) with JSON persistence via `PersistenceManager`.
- **Protocol**: `SecurityScanner` protocol with `Scan(context: ScanContext) async throws -> [ScanFinding]`.
- **Coordinator**: `ScanCoordinator.actor` using `TaskGroup` to run scanners concurrently and persist results.
- **Permission manager**: Full Disk Access check via `NSWorkspace`.
- **App entry**: CLI `@main` (`MacGuardProCLI/main.swift`); graphical entry via the `ui` subcommand (`MacGuardProCLI/UI.swift`).

## Phase 5–7 (Scanner Modules — Done; Needs Polish)

Scanners implemented (mostly compiling):
1. `FileScanner`
2. `StartupInspector`
3. `ProcessInspector`
4. `CodeSigningVerifier`
5. `NodeScanner`
6. `PhpScanner`
7. `WordPressScanner`
8. `DockerScanner`
9. `CredentialScanner`
10. `NetworkMonitor`
11. `SecurityAuditor`

Remaining work is toolchain-gated (full Xcode for the 13-item sidebar/SwiftData migration, Developer ID for notarization); see LIMITATIONS.md.

## Phase 8–10 (UI Layer — Partial)

- `ContentView` with `TabView` (Overview, Permissions, Settings, Scan History, About).
- `DashboardView`, `PermissionSetupView`, `SettingsView`, `ScanHistoryView`, `AboutView`.
- ✅ **Basic SwiftUI UI**: `MacGuardProCLI ui` opens a tabbed window (Findings with severity filter + quarantine/allowlist-hash actions, History, Quarantine restore/delete, Allowlist add/remove, mode picker + scan runner, report export) via `NSHostingView`; state is `ObservableObject`-based (no `@State` macros in this toolchain). Launch-verified.
- ✅ **Sidebar UI**: `NavigationSplitView` with 11 sections — Overview (stat cards, severity breakdown, top scanners, latest session), Findings, History, Quarantine, Allowlist, Permissions (Full Disk Access heuristic, per-path readability, settings shortcut), Signatures (loaded count + live matches), Reports (per-format export to `~/Downloads/MacGuardProReports`), Schedule (LaunchAgent plist status/install), Settings (key-value CRUD via `PersistenceManager`), About (version + dataset stats) — selection via manual `Binding`, no `@State` macros. Expanding to the full 13-item sidebar awaits a full Xcode toolchain.

## Phase 11–15 (To Implement)

- **Quarantine engine**: ✅ `QuarantineRecord` + quarantine/restore/delete via `PersistenceManager` and CLI (`quarantine add/list/restore/delete`); tested end-to-end including SHA-256 capture. `quarantine findings [severity] [apply]` bulk-quarantines files from persisted findings that recommend quarantine (dry-run by default; allowlisted findings skipped).
- **Allowlist**: ✅ `AllowlistEntry` + `isAllowlisted(path:)`; CLI `allowlist add/list/remove/check` tested (UI view still pending). Scans are allowlist-aware: `ScanCoordinator` marks findings matching an allowlisted path (exact/directory-prefix) or SHA-256 hash (CLI loads entries into `ScanContext`).
- **Report export**: ✅ JSON, CSV, and PDF (CoreGraphics `ReportExporter.exportPDF`) via CLI `scan`/`export`; tested. CSV output is RFC 4180-escaped (verified round-trip through a real parser).
- **Threat intelligence update**: ✅ `SignatureDatabase` loads JSON signatures; `matches(_:)` is pattern-based (title/path/evidence substring, case-insensitive) — category-triggered matching was removed after producing false positives. 8 bundled signatures ship in `MacGuardPro/Resources/Signatures/`. `signatures update <url>` downloads a JSON feed (validated before saving) into `~/Library/Application Support/MacGuardPro/Signatures/`, merged with the bundled set (duplicates skipped by signature id); no default public feed URL is shipped — bring your own feed. Verified end-to-end against a local HTTP server.
- **Scheduled scans**: ✅ `ScanScheduler` timer + LaunchAgent plist writer; CLI `install-schedule` writes a validated plist (not auto-loaded). CLI `schedule <seconds> [mode] [path]` runs in-process timer scans (verified ticking with custom mode).
- **FSEvents monitoring**: ✅ `FSEventsMonitor` + CLI `watch` command; live file-change events verified. Full Endpoint Security integration remains future work.

## Phase 16+ (Polish & Tests)

- Core tests under `Tests/MacGuardProTests/` (scanner logic, persistence round-trips).
- Full Xcode project migration for `@Model` SwiftData support.
- PDF report generation (✅ graphical PDFKit layout: title band, per-severity count chips, finding blocks with severity chips, page footers; verified `%PDF` + 40 pages on the 68-finding dataset).
- App bundle: ✅ `scripts/make-app.sh [debug|release]` assembles an ad-hoc-signed `MacGuardPro.app` (Info.plist, hardened runtime, SPM resources in `Contents/Resources`, wrapper launches `ui`); verified bundled signatures + UI launch from inside the bundle. Notarized release signing still TODO.
- Document: README.md, PERMISSIONS.md, PRIVACY.md, LIMITATIONS.md, ROADMAP.md.

---

_Last updated: 2026-12-10_