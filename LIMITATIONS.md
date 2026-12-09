# LIMITATIONS

## Known Limitations

1. **No native SwiftData** – The `@Model` macro approach was abandoned because it fails to compile without Xcode. This project uses plain Swift classes for persistence, which is functionally equivalent but requires manual JSON handling.
2. **SwiftUI UI is a development front-end** – `MacGuardProCLI ui` launches a real SwiftUI window (Overview, Findings, History, Quarantine, Allowlist, Permissions, Signatures, Reports, Schedule, Settings, About in a `NavigationSplitView` sidebar + detail) hosted via `NSHostingView` in an `NSWindow`. State uses `ObservableObject`/`@Published` with manual `Binding`s because the `@State`-family macros require the unavailable `SwiftUIMacros` plugin; a notarized release bundle is not yet produced (`scripts/make-app.sh` builds a dev bundle, ad-hoc hardened-runtime signed, wrapper launches `ui`), and the sidebar covers eleven sections rather than the full 13-item version planned for an Xcode toolchain.
3. **Endpoint Security** – FSEvents monitoring is a stretch goal; on this build we fall back to subprocess checks (`csrutil`, `spctl`, `fdesetup`) for SIP, FileVault, Gatekeeper, Firewall, and Auto Updates status.
4. **External-tool scanners** – NodeScanner (npm audit via /usr/bin/env), PhpScanner, DockerScanner, and CodeSigningVerifier shell out to system tools; findings depend on those tools being installed and on their output formats (npm audit parsing expects the npm >= 7 vulnerabilities shape, with v6 advisories as fallback).
5. **FSEvents monitoring (library-level)** – `FSEventsMonitor` + CLI `watch` command provide real-time file-change events (verified), but full Endpoint Security framework integration (process/file authorization callbacks) remains a stretch goal requiring an ES entitlement; code-signing verification still runs per-file via `codesign`/`spctl`.
6. **PDF export via CoreGraphics** – `ReportExporter.exportPDF` generates paginated PDF reports (used by CLI `scan`/`export`); PDFKit is not required for creation. Reports are text-laid-out summaries, not graphically designed documents.
8. **Heuristic false positives** – `ProcessInspector` flags processes by substring-matching command lines against known-bad names (e.g. `shell`, `reverse`) and by location (`/tmp`, `~/Library/Application Support`). Developer tools with long argument lists (e.g. Claude Code, Electron helpers) can trip these heuristics; treat `critical` process findings as prompts to investigate, not proof of malware.
9. **Scan duration** – A full quick scan takes several minutes: `FileScanner` hashes files under `/Applications` and `CodeSigningVerifier` invokes `spctl --assess` (Gatekeeper) per app, which is inherently slow. Scans are cancellable via `ScanCoordinator.cancel()` (TaskGroup propagation) but individual subprocess calls (`codesign`, `spctl`, `npm`) cannot be interrupted mid-flight.
7. **Test environment** – XCTest dependency cannot be resolved in the CommandLineTools-only sandbox; tests exist but cannot run here.

## Build & Runtime Constraints

- Built with **swiftc** (Command Line Tools), macOS 14+, SDK MacOSX27.2.
- Requires **non-sandboxed hardened runtime** entitlement for distribution.
- Uses **TCC (Transparency, Consent, and Control)** for Full Disk Access — user must grant permission at install time.
- No reliance on SwiftUI's `@State` macros (plugin unavailable); the `ui` front-end uses `ObservableObject`/`@Published` with manual `Binding` wrappers.

For more details see [ROADMAP.md].
10. **WordPressScanner scope** – checks wp-config salts/debug mode, PHP files in wp-content/uploads, and suspicious PHP patterns in plugins/themes; it does not verify core file integrity against wordpress.org hashes or check plugin/theme versions against vulnerability databases.
11. **Signature feed** – `signatures update <url>` requires a user-supplied http(s) URL to a JSON feed (`Signature` or `[Signature]`); there is no built-in default feed. Downloads are validated before saving, and merged feeds dedupe by signature `id` (the bundled copy wins on collision, so feeds should use fresh ids).