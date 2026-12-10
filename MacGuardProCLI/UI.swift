import AppKit
import Foundation
import MacGuardPro
import SwiftUI

// MARK: - UI entry point

/// SwiftUI front-end for MacGuard Pro, hosted in an AppKit window from the
/// CLI binary (no app bundle required for development use).
///
/// State is managed with ObservableObject/@Published only: the @State-family
/// property wrappers are implemented as macros in this SDK and the
/// SwiftUIMacros plugin is unavailable in the CommandLineTools toolchain
/// (verified: "external macro implementation type 'SwiftUIMacros.StateMacro'
/// could not be found"). Bindings are constructed manually instead.
enum MacGuardUI {
    static var retainedStatusBarController: StatusBarController?

    @MainActor
    static func run() {
        let app = NSApplication.shared
        app.setActivationPolicy(.regular)

        let model = MacGuardViewModel()
        let menuActions = AppMenuActions()
        menuActions.model = model
        installMacGuardMainMenu(actions: menuActions)
        let rootView = MacGuardRootView(model: model)
        let hostingView = NSHostingView(rootView: rootView)
        hostingView.translatesAutoresizingMaskIntoConstraints = false

        let visible = NSScreen.main?.visibleFrame ?? NSRect(x: 0, y: 0, width: 1280, height: 800)
        let winW = min(max(visible.width * 0.84, 1000), 1400)
        let winH = min(max(visible.height * 0.88, 680), 880)
        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: winW, height: winH),
            styleMask: [.titled, .closable, .resizable, .miniaturizable],
            backing: .buffered,
            defer: false
        )
        window.minSize = NSSize(width: 1000, height: 680)
        window.title = "MacGuard Pro"
        window.contentView = hostingView
        if let contentView = window.contentView {
            NSLayoutConstraint.activate([
                hostingView.leadingAnchor.constraint(equalTo: contentView.leadingAnchor),
                hostingView.trailingAnchor.constraint(equalTo: contentView.trailingAnchor),
                hostingView.topAnchor.constraint(equalTo: contentView.topAnchor),
                hostingView.bottomAnchor.constraint(equalTo: contentView.bottomAnchor),
            ])
        }
        let delegate = UIWindowDelegate()
        window.delegate = delegate
        window.center()
        window.makeKeyAndOrderFront(nil)
        app.activate(ignoringOtherApps: true)
        retainedStatusBarController = StatusBarController(window: window)
        app.run()
    }
}

final class AppMenuActions: NSObject {
    weak var model: MacGuardViewModel?
    
    @objc func showAbout() {
        DispatchQueue.main.async { [weak self] in
            self?.model?.selectedTab = 10
        }
    }
}

func installMacGuardMainMenu(actions: AppMenuActions) {
    let mainMenu = NSMenu()
    
    let appMenu = NSMenu(title: "MacGuard Pro")
    let aboutItem = NSMenuItem(title: "About MacGuard Pro", action: #selector(AppMenuActions.showAbout), keyEquivalent: ",")
    aboutItem.target = actions
    appMenu.addItem(aboutItem)
    appMenu.addItem(.separator())
    appMenu.addItem(NSMenuItem(title: "Hide MacGuard Pro", action: #selector(NSApplication.hide(_:)), keyEquivalent: "h"))
    let hideOthers = NSMenuItem(title: "Hide Others", action: #selector(NSApplication.hideOtherApplications(_:)), keyEquivalent: "h")
    hideOthers.keyEquivalentModifierMask = [.command, .option]
    appMenu.addItem(hideOthers)
    appMenu.addItem(NSMenuItem(title: "Show All", action: #selector(NSApplication.unhideAllApplications(_:)), keyEquivalent: ""))
    appMenu.addItem(.separator())
    appMenu.addItem(NSMenuItem(title: "Quit MacGuard Pro", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q"))
    let appItem = NSMenuItem(title: "MacGuard Pro", action: nil, keyEquivalent: "")
    appItem.submenu = appMenu
    mainMenu.addItem(appItem)
    
    let editMenu = NSMenu(title: "Edit")
    editMenu.addItem(NSMenuItem(title: "Cut", action: Selector("cut:"), keyEquivalent: "x"))
    editMenu.addItem(NSMenuItem(title: "Copy", action: Selector("copy:"), keyEquivalent: "c"))
    editMenu.addItem(NSMenuItem(title: "Paste", action: Selector("paste:"), keyEquivalent: "v"))
    editMenu.addItem(NSMenuItem(title: "Select All", action: Selector("selectAll:"), keyEquivalent: "a"))
    let editItem = NSMenuItem()
    editItem.submenu = editMenu
    mainMenu.addItem(editItem)
    
    let windowMenu = NSMenu(title: "Window")
    windowMenu.addItem(NSMenuItem(title: "Minimize", action: #selector(NSWindow.miniaturize(_:)), keyEquivalent: "m"))
    windowMenu.addItem(NSMenuItem(title: "Zoom", action: #selector(NSWindow.zoom(_:)), keyEquivalent: ""))
    windowMenu.addItem(.separator())
    windowMenu.addItem(NSMenuItem(title: "Close Window", action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w"))
    let windowItem = NSMenuItem()
    windowItem.submenu = windowMenu
    mainMenu.addItem(windowItem)
    
    NSApp.mainMenu = mainMenu
}

// MARK: - Menu-bar status item (Monitor popover)

@MainActor
final class StatusMonitorModel: ObservableObject {
    @Published var snapshot: SystemSnapshot?
    private var timer: Timer?

    init() {
        refresh()
        timer = Timer.scheduledTimer(withTimeInterval: 5.0, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.refresh() }
        }
    }

    func refresh() {
        snapshot = SystemMonitor.snapshot()
    }

    deinit { timer?.invalidate() }
}

struct MonitorPopoverView: View {
    @ObservedObject var model: StatusMonitorModel
    var onOpen: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Image(systemName: "shield.checkered").foregroundColor(.blue)
                Text("MacGuard Pro").font(.headline)
                Spacer()
                Button("Refresh") { model.refresh() }
            }
            if let snap = model.snapshot {
                Grid(alignment: .leading, horizontalSpacing: 14, verticalSpacing: 6) {
                    GridRow {
                        Text("CPU").foregroundColor(.secondary)
                        Text(String(format: "%.1f%%", snap.cpuPercent)).monospacedDigit().bold()
                    }
                    GridRow {
                        Text("Memory").foregroundColor(.secondary)
                        Text("\(Int(snap.memoryPercent))% · \(snap.memoryPressure)").monospacedDigit().bold()
                    }
                    GridRow {
                        Text("Disk free").foregroundColor(.secondary)
                        Text(FileSizeHelper.formatted(snap.freeDiskBytes)).monospacedDigit().bold()
                    }
                    GridRow {
                        Text("Battery").foregroundColor(.secondary)
                        if let pct = snap.batteryPercent {
                            Text("\(pct)%\(snap.batteryCharging == true ? " (charging)" : "")").monospacedDigit().bold()
                        } else {
                            Text("—").foregroundColor(.secondary)
                        }
                    }
                }
                Divider()
                Text("Top CPU apps").font(.subheadline.weight(.semibold))
                ForEach(snap.topProcesses.prefix(4)) { process in
                    HStack(spacing: 8) {
                        Image(systemName: "cpu").foregroundColor(.orange)
                        Text(process.name).lineLimit(1)
                        Spacer()
                        Text(String(format: "%.1f%%", process.cpuPercent)).monospacedDigit().foregroundColor(.secondary)
                    }
                    .font(.callout)
                }
                if snap.topProcesses.isEmpty {
                    Text("No process data.").font(.caption).foregroundColor(.secondary)
                }
            } else {
                Text("Collecting stats…").foregroundColor(.secondary)
            }
            Divider()
            HStack(spacing: 8) {
                Button("Open MacGuard Pro") { onOpen() }
                    .keyboardShortcut(.defaultAction)
                Button("Quit") { NSApplication.shared.terminate(nil) }
            }
        }
        .padding(14)
        .frame(width: 300)
    }
}

@MainActor
final class StatusBarController: NSObject {
    private var statusItem: NSStatusItem?
    private var popover: NSPopover?
    private var model: StatusMonitorModel?
    private weak var window: NSWindow?

    init(window: NSWindow) {
        self.window = window
        super.init()
        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        if let button = item.button {
            button.image = NSImage(systemSymbolName: "shield.checkered", accessibilityDescription: "MacGuard Pro Monitor")
            button.target = self
            button.action = #selector(togglePopover(_:))
            button.toolTip = "MacGuard Pro — system monitor"
        }
        statusItem = item

        let monitorModel = StatusMonitorModel()
        model = monitorModel
        let popoverView = MonitorPopoverView(model: monitorModel) { [weak self] in
            self?.popover?.performClose(nil)
            self?.window?.makeKeyAndOrderFront(nil)
            NSApplication.shared.activate(ignoringOtherApps: true)
        }
        let popover = NSPopover()
        popover.behavior = .transient
        popover.contentSize = NSSize(width: 328, height: 300)
        popover.contentViewController = NSHostingController(rootView: popoverView)
        self.popover = popover
    }

    @objc private func togglePopover(_ sender: Any?) {
        guard let popover, let button = statusItem?.button else { return }
        if popover.isShown {
            popover.performClose(sender)
        } else {
            model?.refresh()
            popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
        }
    }
}

final class UIWindowDelegate: NSObject, NSWindowDelegate {
    func windowWillClose(_ notification: Notification) {
        NSApp.terminate(nil)
    }
}

struct ScannerCountEntry: Identifiable {
    var id: String { name }
    let name: String
    let count: Int
}

struct SignatureMatchEntry: Identifiable {
    let id = UUID()
    let name: String
    let severity: ThreatSeverity
    let findingTitle: String
    let scannerID: String
}

struct PathStatusEntry: Identifiable {
    var id: String { path }
    let path: String
    let readable: Bool
}

// MARK: - View model

@MainActor
final class MacGuardViewModel: ObservableObject {
    @Published var findings: [ScanFindingRecord] = []
    @Published var sessions: [ScanSession] = []
    @Published var quarantineRecords: [QuarantineRecord] = []
    @Published var allowlistEntries: [AllowlistEntry] = []
    @Published var isScanning = false
    @Published var statusText = "Ready"
    @Published var errorLog: [String] = []
    @Published var modeName = "quick"
    @Published var customPath = ""
    @Published var severityFilter: ThreatSeverity?
    @Published var selectedTab = 0
    @Published var newAllowlistPath = ""
    @Published var pathStatuses: [PathStatusEntry] = []
    @Published var hasFullDiskAccess = false
    @Published var signatureCount = 0
    @Published var signatureMatches: [SignatureMatchEntry] = []
    @Published var settingsEntries: [AppSettings] = []
    @Published var newSettingKey = ""
    @Published var newSettingValue = ""
    @Published var launchAgentInstalled = false
    // MARK: Smart Care / Cleanup / Protection / Performance / Applications / Space / Cloud / Monitor
    @Published var busyFeatures: Set<String> = []
    var isFeatureBusy: Bool { !busyFeatures.isEmpty }
    func isBusy(_ id: String) -> Bool { busyFeatures.contains(id) }
    @Published var smartCareReport: SmartCareReport?
    @Published var cleanupItems: [CleanupItem] = []
    @Published var cleanupMinSizeMB = 1.0
    @Published var duplicateGroups: [DuplicateGroup] = []
    @Published var duplicateRootsText = ""
    @Published var clutterItems: [ClutterItem] = []
    @Published var similarImageGroups: [SimilarImageGroup] = []
    @Published var browserFootprints: [BrowserFootprint] = []
    @Published var clearBrowserHistory = false
    @Published var startupItems: [StartupItem] = []
    @Published var disabledStartupLabels: [String] = []
    @Published var installedApps: [InstalledApp] = []
    @Published var appUpdates: [AppUpdate] = []
    @Published var appSearchText = ""
    @Published var cloudFolders: [CloudFolder] = []
    @Published var cloudItems: [CloudItem] = []
    @Published var spaceRootPath = NSHomeDirectory()
    @Published var spaceNodes: [SpaceNode] = []
    @Published var systemSnapshot: SystemSnapshot?
    @Published var maintenanceResults: [MaintenanceService.Result] = []
    @Published var protectionModeName = "quick"

    init() {
        reload()
    }

    func reload() {
        let pm = PersistenceManager.shared
        findings = pm.loadFindings()
        sessions = pm.loadSessions().sorted { $0.startDate > $1.startDate }
        quarantineRecords = pm.loadQuarantine()
        allowlistEntries = pm.loadAllowlist()
        
        // Permissions (Full Disk Access heuristic + per-path readability)
        let permissionManager = PermissionManager.shared
        hasFullDiskAccess = permissionManager.hasFullDiskAccess
        pathStatuses = permissionManager.pathStatuses().map { PathStatusEntry(path: $0.path, readable: $0.readable) }
        
        // Signatures: bundled set merged with any downloaded feed.
        let sigDB = SignatureDatabase()
        let sigDir = NSHomeDirectory() + "/Library/Application Support/MacGuardPro/Signatures"
        if FileManager.default.fileExists(atPath: sigDir) {
            sigDB.loadSignatures(from: URL(filePath: sigDir))
        }
        signatureCount = sigDB.count
        var matches: [SignatureMatchEntry] = []
        for finding in findings {
            for sig in sigDB.matches(finding) {
                matches.append(SignatureMatchEntry(name: sig.name, severity: sig.severity, findingTitle: finding.title, scannerID: finding.scannerID))
            }
        }
        signatureMatches = matches
        
        settingsEntries = pm.loadSettings().sorted { $0.key < $1.key }
        launchAgentInstalled = FileManager.default.fileExists(atPath: launchAgentPath)
    }
    
    var launchAgentPath: String {
        NSHomeDirectory() + "/Library/LaunchAgents/com.macguardpro.scheduler.plist"
    }
    
    func saveSetting() {
        let key = newSettingKey.trimmingCharacters(in: .whitespaces)
        guard !key.isEmpty else {
            statusText = "Setting key is required"
            return
        }
        PersistenceManager.shared.setSetting(key: key, value: newSettingValue)
        newSettingKey = ""
        newSettingValue = ""
        statusText = "Saved setting \\(key)"
        reload()
    }
    
    func deleteSetting(_ entry: AppSettings) {
        PersistenceManager.shared.deleteSetting(key: entry.key)
        statusText = "Deleted setting \\(entry.key)"
        reload()
    }
    
    func installLaunchAgent() {
        let scheduler = ScanScheduler(coordinator: ScanCoordinator(scanners: MacGuardProCLI.scanners(for: .scheduled)))
        do {
            try scheduler.writeLaunchAgent(plistPath: launchAgentPath)
            statusText = "LaunchAgent plist written (not loaded)"
        } catch {
            statusText = "Install failed: \(error)"
            logError(statusText)
        }
        reload()
    }
    
    func exportToDownloads(format: ExportFormat) {
        let findings = PersistenceManager.shared.loadFindings()
        guard !findings.isEmpty else {
            statusText = "No findings to export"
            return
        }
        do {
            let data = try ReportExporter.export(findings, format: format)
            let dir = NSHomeDirectory() + "/Downloads/MacGuardProReports"
            try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
            let name: String
            switch format {
            case .json: name = "macguard-report.json"
            case .csv: name = "macguard-report.csv"
            case .pdf: name = "macguard-report.pdf"
            }
            let dest = dir + "/" + name
            try data.write(to: URL(filePath: dest))
            statusText = "Wrote \\(dest)"
        } catch {
            statusText = "Export failed: \\(error)"
        }
    }
    
    func openFullDiskSettings() {
        PermissionManager.shared.requestFullDiskAccess()
    }
    
    var severityCounts: [ThreatSeverity: Int] {
        Dictionary(grouping: findings, by: \.severity).mapValues { $0.count }
    }
    
    var scannerCounts: [ScannerCountEntry] {
        Dictionary(grouping: findings, by: \.scannerID)
            .map { ScannerCountEntry(name: $0.key, count: $0.value.count) }
            .sorted { $0.count > $1.count }
    }
    
    var criticalHighCount: Int {
        findings.filter { $0.severity == .critical || $0.severity == .high }.count
    }
    
    var allowlistedCount: Int {
        findings.filter(\.isAllowlisted).count
    }

    var filteredFindings: [ScanFindingRecord] {
        guard let severityFilter else { return findings }
        return findings.filter { $0.severity == severityFilter }
    }

    func runScan() {
        guard !isScanning else { return }
        let mode = ScanMode(rawValue: modeName) ?? .quick
        let path = customPath.trimmingCharacters(in: .whitespaces)
        if mode == .custom && path.isEmpty {
            statusText = "Custom mode needs a folder path"
            return
        }
        isScanning = true
        statusText = "Scanning (\(mode.displayName))…"
        Task {
            let coordinator = ScanCoordinator(scanners: MacGuardProCLI.scanners(for: mode))
            let entries = PersistenceManager.shared.loadAllowlist()
            let excludedSetting = PersistenceManager.shared.getSetting(key: "scan.excludePaths") ?? ""
            let excludedPaths = Set(excludedSetting.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty })
            let context = ScanContext(
                mode: mode,
                excludedPaths: excludedPaths,
                allowlistedPaths: Set(entries.map(\.path).filter { !$0.isEmpty }),
                allowlistedHashes: Set(entries.compactMap(\.sha256)),
                customPath: mode == .custom ? path : nil
            )
            do {
                let (session, scanned) = try await coordinator.scan(context: context)
                PersistenceManager.shared.addSession(session)
                PersistenceManager.shared.saveFindings(scanned.map { ScanFindingRecord(from: $0) })
                let allowed = scanned.filter(\.isAllowlisted).count
                statusText = "Scan complete: \(scanned.count) finding(s) (\(allowed) allowlisted)"
                reload()
            } catch {
                statusText = "Scan failed: \(error)"
                logError(statusText)
            }
            isScanning = false
        }
    }

    func quarantineFinding(_ finding: ScanFindingRecord) {
        guard let path = finding.filePath else {
            statusText = "Finding has no file path"
            return
        }
        if PersistenceManager.shared.quarantineFile(at: path, reason: "finding: \(finding.title) [\(finding.severity.rawValue)]") {
            statusText = "Quarantined \(path)"
            reload()
        } else {
            statusText = "Quarantine failed for \(path)"
            logError(statusText)
        }
    }

    func isCleanable(_ finding: ScanFindingRecord) -> Bool {
        guard finding.recommendedAction == .quarantine, !finding.isAllowlisted,
              let path = finding.filePath, !path.isEmpty else { return false }
        return FileManager.default.fileExists(atPath: path)
    }

    var cleanableCount: Int {
        findings.filter { isCleanable($0) }.count
    }

    func cleanThreats() {
        var cleaned = 0
        var gone = 0
        var seen = Set<String>()
        for finding in findings where isCleanable(finding) {
            guard let path = finding.filePath, seen.insert(path).inserted else { continue }
            if PersistenceManager.shared.quarantineFile(at: path, reason: "bulk clean: \(finding.title) [\(finding.severity.rawValue)]") {
                cleaned += 1
            } else {
                gone += 1
            }
        }
        reload()
        if cleaned > 0 {
            statusText = "Cleaned \(cleaned) threat(s) — moved to quarantine (restore from the Quarantine tab)"
        } else if gone > 0 {
            statusText = "Nothing left to clean — \(gone) file(s) already gone"
        } else {
            statusText = "No findings are marked for quarantine"
        }
    }

    func logError(_ message: String) {
        let stamp = ISO8601DateFormatter().string(from: Date())
        errorLog.insert("[\(stamp)] \(message)", at: 0)
        if errorLog.count > 50 { errorLog.removeLast(errorLog.count - 50) }
    }
    
    func diagnosticsText() -> String {
        var lines = [
            "MacGuard Pro error report — \(ISO8601DateFormatter().string(from: Date()))",
            "Version: 1.0.3",
            "macOS: \(ProcessInfo.processInfo.operatingSystemVersionString)",
            "Findings: \(findings.count) · Sessions: \(sessions.count) · Quarantined: \(quarantineRecords.count) · Allowlist: \(allowlistEntries.count) · Signatures: \(signatureCount)",
            "",
            "Recent errors:",
        ]
        lines += errorLog.isEmpty ? ["(none recorded this session)"] : errorLog
        return lines.joined(separator: "\n")
    }
    
    func copyErrorReport() {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(diagnosticsText(), forType: .string)
        statusText = "Error report copied to clipboard"
    }
    
    func saveErrorReport() {
        let dir = FileManager.default.homeDirectoryForCurrentUser.path + "/Downloads/MacGuardProReports"
        try? FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        let path = dir + "/error-report.txt"
        do {
            try diagnosticsText().write(toFile: path, atomically: true, encoding: .utf8)
            statusText = "Error report saved to \(path)"
        } catch {
            statusText = "Save failed: \(error)"
            logError(statusText)
        }
    }
    
    func restoreQuarantine(_ record: QuarantineRecord) {
        statusText = PersistenceManager.shared.restoreQuarantine(id: record.id)
            ? "Restored \(record.originalPath ?? record.id.uuidString)"
            : "Restore failed"
        reload()
    }

    func deleteQuarantine(_ record: QuarantineRecord) {
        statusText = PersistenceManager.shared.deleteQuarantineItem(id: record.id)
            ? "Deleted quarantine entry"
            : "Delete failed"
        reload()
    }

    func allowlistFinding(_ finding: ScanFindingRecord) {
        guard let sha = finding.sha256 else {
            statusText = "Finding has no SHA-256 to allowlist"
            return
        }
        PersistenceManager.shared.addToAllowlist(AllowlistEntry(path: "", reason: "finding: \(finding.title)", sha256: sha))
        statusText = "Allowlisted hash \(String(sha.prefix(12)))…"
        reload()
    }

    func addAllowlistPath() {
        let path = newAllowlistPath.trimmingCharacters(in: .whitespaces)
        guard !path.isEmpty else { return }
        PersistenceManager.shared.addToAllowlist(AllowlistEntry(path: path, reason: "via UI"))
        newAllowlistPath = ""
        statusText = "Allowlisted \(path)"
        reload()
    }

    func removeAllowlist(_ entry: AllowlistEntry) {
        PersistenceManager.shared.removeFromAllowlist(id: entry.id)
        statusText = "Removed allowlist entry"
        reload()
    }

    func exportReports() {
        do {
            try MacGuardProCLI.writeReports(PersistenceManager.shared.loadFindings())
            statusText = "Reports exported to current directory"
        } catch {
            statusText = "Export failed: \(error)"
            logError(statusText)
        }
    }
    // MARK: - Smart Care / Cleanup / Protection / Performance / Applications / Space / Cloud / Monitor actions

    private func featureTask(_ id: String, _ status: String, _ work: @escaping () async -> Void) {
        if busyFeatures.contains(id) {
            statusText = "\(featureDisplayName(id)) is already running — please wait…"
            return
        }
        busyFeatures.insert(id)
        statusText = status
        Task {
            await work()
            busyFeatures.remove(id)
        }
    }

    private func featureDisplayName(_ id: String) -> String {
        switch id {
        case "smartcare": return "Smart Care"
        case "cleanup-scan": return "Cleanup scan"
        case "cleanup-clean": return "Cleanup"
        case "duplicates": return "Duplicate finder"
        case "duplicates-remove": return "Duplicate removal"
        case "clutter": return "Clutter scan"
        case "browsers": return "Browser inspection"
        case "browser-clean": return "Browser cleanup"
        case "startup": return "Startup items"
        case "apps": return "App listing"
        case "app-uninstall": return "Uninstall"
        case "app-reset": return "App reset"
        case "updates": return "Update check"
        case "cloud": return "Cloud scan"
        case "cloud-clear": return "Cloud cleanup"
        case "space": return "Space Lens"
        case "snapshot": return "System snapshot"
        case "maintenance-all": return "Maintenance"
        default:
            if id.hasPrefix("maintenance-") { return String(id.dropFirst("maintenance-".count)) }
            return id
        }
    }

    func revealInFinder(_ path: String) {
        NSWorkspace.shared.activateFileViewerSelecting([URL(filePath: path)])
    }

    func runSmartCare() {
        featureTask("smartcare", "Smart Care running — malware, cleanup, duplicates, browsers…") {
            do {
                let report = try await SmartCareService.run { [weak self] in
                    guard let self else { return (0, 0) }
                    let mode = ScanMode(rawValue: self.modeName) ?? .quick
                    let coordinator = ScanCoordinator(scanners: MacGuardProCLI.scanners(for: mode))
                    let entries = PersistenceManager.shared.loadAllowlist()
                    let excludedSetting = PersistenceManager.shared.getSetting(key: "scan.excludePaths") ?? ""
                    let excludedPaths = Set(excludedSetting.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty })
                    let context = ScanContext(
                        mode: mode,
                        excludedPaths: excludedPaths,
                        allowlistedPaths: Set(entries.map(\.path).filter { !$0.isEmpty }),
                        allowlistedHashes: Set(entries.compactMap(\.sha256)),
                        customPath: nil
                    )
                    let (session, scanned) = try await coordinator.scan(context: context)
                    PersistenceManager.shared.addSession(session)
                    PersistenceManager.shared.saveFindings(scanned.map { ScanFindingRecord(from: $0) })
                    let critHigh = scanned.filter { $0.severity == .critical || $0.severity == .high }.count
                    return (scanned.count, critHigh)
                }
                self.smartCareReport = report
                self.statusText = "Smart Care complete — health \(report.healthScore) (\(report.healthLabel)), \(report.malwareFindings) finding(s)"
                self.reload()
            } catch {
                self.statusText = "Smart Care failed: \(error)"
                self.logError(self.statusText)
            }
        }
    }

    func runProtectionScan() {
        modeName = protectionModeName
        selectedTab = 1
        runScan()
    }

    func scanCleanup() {
        featureTask("cleanup-scan", "Scanning for clutter…") {
            let minBytes = Int64(self.cleanupMinSizeMB * 1024 * 1024)
            self.cleanupItems = await CleanupService.scan(minSizeBytes: minBytes)
            let total = self.cleanupItems.reduce(Int64(0)) { $0 + $1.sizeBytes }
            self.statusText = "Cleanup: \(self.cleanupItems.count) item(s), \(FileSizeHelper.formatted(total)) reclaimable"
        }
    }

    private func rootsFromText() -> [String] {
        let parts = duplicateRootsText.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        return parts.isEmpty ? ClutterFinder.defaultRoots : parts
    }

    func cleanCleanupItems(_ items: [CleanupItem]) {
        featureTask("cleanup-clean", "Moving \(items.count) item(s) to Trash…") {
            let moved = await Task.detached(priority: .utility) { CleanupService.clean(items: items) }.value
            let paths = Set(items.map(\.path))
            self.cleanupItems.removeAll { paths.contains($0.path) }
            self.statusText = "Moved \(moved) item(s) to Trash (recoverable from Trash)"
        }
    }

    func trashPath(_ path: String, doneMessage: String) {
        if FileSizeHelper.moveToTrash(path: path) {
            statusText = doneMessage
        } else {
            statusText = "Could not trash \(path)"
            logError(statusText)
        }
    }

    func scanDuplicates() {
        featureTask("duplicates", "Finding duplicate files…") {
            self.duplicateGroups = await DuplicateFinder.find(in: self.rootsFromText())
            let total = DuplicateFinder.reclaimableBytes(in: self.duplicateGroups)
            self.statusText = "Duplicates: \(self.duplicateGroups.count) group(s), \(FileSizeHelper.formatted(total)) reclaimable"
        }
    }

    func removeDuplicateCopies(group: DuplicateGroup) {
        guard group.paths.count > 1 else { return }
        featureTask("duplicates-remove", "Removing duplicate copies…") {
            let paths = Array(group.paths.dropFirst())
            let moved = await Task.detached(priority: .utility) { () -> Int in
                var n = 0
                for path in paths where FileSizeHelper.moveToTrash(path: path) { n += 1 }
                return n
            }.value
            self.duplicateGroups.removeAll { $0.id == group.id }
            self.statusText = "Removed \(moved) duplicate copie(s), kept 1 — \(FileSizeHelper.formatted(group.sizeBytes)) reclaimed"
        }
    }

    func scanClutter() {
        featureTask("clutter", "Scanning clutter & similar images…") {
            self.clutterItems = await ClutterFinder.find(in: ClutterFinder.defaultRoots)
            self.similarImageGroups = await SimilarImageFinder.find(in: self.rootsFromText())
            self.statusText = "Clutter: \(self.clutterItems.count) large/old file(s), \(self.similarImageGroups.count) similar-image group(s)"
        }
    }

    func removeClutter(item: ClutterItem) {
        trashPath(item.path, doneMessage: "Moved \(item.path) to Trash")
        clutterItems.removeAll { $0.id == item.id }
    }

    func scanBrowsers() {
        featureTask("browsers", "Inspecting browsers…") {
            self.browserFootprints = await BrowserCleaner.footprints()
            self.statusText = "Browsers: \(self.browserFootprints.count) found"
        }
    }

    func cleanBrowser(_ footprint: BrowserFootprint) {
        let includeHistory = clearBrowserHistory
        featureTask("browser-clean", "Cleaning \(footprint.browser)…") {
            let moved = await Task.detached(priority: .utility) { BrowserCleaner.clean(footprint, includeHistory: includeHistory) }.value
            self.statusText = "Cleaned \(footprint.browser): \(moved) location(s) moved to Trash"
            self.scanBrowsersRefresh()
        }
    }

    private func scanBrowsersRefresh() {
        Task {
            browserFootprints = await BrowserCleaner.footprints()
        }
    }

    func loadStartupItems() {
        featureTask("startup", "Loading startup items…") {
            self.startupItems = await StartupManagerService.items()
            self.disabledStartupLabels = StartupManagerService.disabledLabels()
            self.statusText = "\(self.startupItems.count) startup item(s), \(self.disabledStartupLabels.count) disabled"
        }
    }

    func disableStartupItem(_ item: StartupItem) {
        if StartupManagerService.disable(item) {
            statusText = "Disabled \(item.label)"
        } else {
            statusText = "Could not disable \(item.label) (system items need admin rights)"
            logError(statusText)
        }
        loadStartupItems()
    }

    func enableStartupItem(label: String) {
        if StartupManagerService.enable(label: label) {
            statusText = "Enabled \(label)"
        } else {
            statusText = "Could not enable \(label)"
            logError(statusText)
        }
        loadStartupItems()
    }

    func loadInstalledApps() {
        featureTask("apps", "Listing installed applications…") {
            self.installedApps = await AppManagerService.installedApps()
            self.statusText = "\(self.installedApps.count) application(s) installed"
        }
    }

    func uninstallApp(_ app: InstalledApp) {
        featureTask("app-uninstall", "Uninstalling \(app.name)…") {
            let outcome = await Task.detached(priority: .utility) { AppManagerService.uninstall(app) }.value
            self.statusText = outcome.appRemoved
                ? "Uninstalled \(app.name) (+ \(outcome.supportRemoved) support file(s) to Trash)"
                : "Could not uninstall \(app.name) (may need admin rights — check the app is not running)"
            if !outcome.appRemoved { self.logError(self.statusText) }
            self.loadInstalledApps()
        }
    }

    func resetApp(_ app: InstalledApp) {
        featureTask("app-reset", "Resetting \(app.name)…") {
            let removed = await Task.detached(priority: .utility) { AppManagerService.reset(app) }.value
            self.statusText = "Reset \(app.name): \(removed) cache/preference file(s) moved to Trash"
        }
    }

    func checkForAppUpdates() {
        featureTask("updates", "Checking application updates (Sparkle feeds)…") {
            if self.installedApps.isEmpty {
                self.installedApps = await AppManagerService.installedApps()
            }
            self.appUpdates = await AppManagerService.availableUpdates(in: self.installedApps)
            self.statusText = "Updates available: \(self.appUpdates.count)"
        }
    }

    func scanCloud() {
        featureTask("cloud", "Scanning cloud folders…") {
            self.cloudFolders = await CloudCleanupService.folders()
            self.cloudItems = await CloudCleanupService.largestItems()
            self.statusText = "Cloud: \(self.cloudFolders.count) folder(s), \(self.cloudItems.count) large file(s)"
        }
    }

    func clearCloudItems(_ items: [CloudItem]) {
        featureTask("cloud-clear", "Moving \(items.count) cloud file(s) to Trash…") {
            let moved = await Task.detached(priority: .utility) { CloudCleanupService.clear(items: items) }.value
            let paths = Set(items.map(\.path))
            self.cloudItems.removeAll { paths.contains($0.path) }
            self.statusText = "Moved \(moved) cloud file(s) to Trash"
        }
    }

    func loadSpaceLens() {
        featureTask("space", "Mapping disk space…") {
            self.spaceNodes = await SpaceLensService.tree(forRoot: self.spaceRootPath)
            self.statusText = "Space Lens: \(self.spaceNodes.count) item(s) in \(self.spaceRootPath)"
        }
    }

    func drillIntoSpace(_ node: SpaceNode) {
        guard node.isDirectory else {
            revealInFinder(node.path)
            return
        }
        spaceRootPath = node.path
        if busyFeatures.contains("space") {
            // A map is already running: wait for it, then map the new folder
            // instead of silently dropping the drill-in.
            Task { [weak self] in
                guard let self else { return }
                var tries = 0
                while self.busyFeatures.contains("space"), tries < 600 {
                    try? await Task.sleep(nanoseconds: 250_000_000)
                    tries += 1
                }
                self.loadSpaceLens()
            }
        } else {
            loadSpaceLens()
        }
    }

    func goUpSpace() {
        let parent = (spaceRootPath as NSString).deletingLastPathComponent
        guard !parent.isEmpty, parent != spaceRootPath else { return }
        spaceRootPath = parent
        if busyFeatures.contains("space") {
            Task { [weak self] in
                guard let self else { return }
                var tries = 0
                while self.busyFeatures.contains("space"), tries < 600 {
                    try? await Task.sleep(nanoseconds: 250_000_000)
                    tries += 1
                }
                self.loadSpaceLens()
            }
        } else {
            loadSpaceLens()
        }
    }

    func refreshSystemSnapshot() {
        featureTask("snapshot", "Reading system snapshot…") {
            self.systemSnapshot = await Task.detached(priority: .utility) { SystemMonitor.snapshot() }.value
        }
    }

    func runMaintenanceAction(_ action: String) {
        featureTask("maintenance-\(action)", "Running \(action)…") {
            let result = await Task.detached(priority: .utility) { () -> MaintenanceService.Result in
                switch action {
                case "Empty Trash": return MaintenanceService.emptyTrash()
                case "Flush DNS Cache": return MaintenanceService.flushDNSCache()
                case "Verify Disk Permissions": return MaintenanceService.checkDiskPermissions()
                case "Free Memory": return MaintenanceService.freeMemory()
                default: return MaintenanceService.Result(action: action, success: false, detail: "Unknown action")
                }
            }.value
            self.maintenanceResults.insert(result, at: 0)
            self.statusText = "\(result.action): \(result.detail)"
            if !result.success { self.logError(self.statusText) }
        }
    }

    func runAllMaintenance() {
        featureTask("maintenance-all", "Running all maintenance tasks…") {
            self.maintenanceResults = await MaintenanceService.runAll()
            let ok = self.maintenanceResults.filter(\.success).count
            self.statusText = "Maintenance: \(ok)/\(self.maintenanceResults.count) task(s) succeeded"
        }
    }
}

// MARK: - Views

/// Gradient primary button: tinted fill, white semibold label, press feedback.
struct PrimaryButtonStyle: ButtonStyle {
    var tint: Color = .blue
    @Environment(\.isEnabled) private var isEnabled
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .foregroundColor(.white)
            .background(
                LinearGradient(colors: [tint, tint.opacity(0.78)],
                               startPoint: .top, endPoint: .bottom)
            )
            .cornerRadius(10)
            .overlay(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .stroke(Color.white.opacity(0.25), lineWidth: 1)
            )
            .shadow(color: tint.opacity(0.35), radius: 6, x: 0, y: 3)
            .opacity(isEnabled ? (configuration.isPressed ? 0.82 : 1) : 0.45)
            .scaleEffect(configuration.isPressed ? 0.97 : 1)
    }
}

/// Compact capsule action button used for row-level actions (Finder, Clean, Run…).
struct SmallButtonStyle: ButtonStyle {
    var tint: Color = .blue
    @Environment(\.isEnabled) private var isEnabled
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: 12, weight: .semibold))
            .foregroundColor(tint)
            .padding(.horizontal, 10)
            .padding(.vertical, 4)
            .background(tint.opacity(configuration.isPressed ? 0.22 : 0.12))
            .cornerRadius(8)
            .overlay(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .stroke(tint.opacity(0.35), lineWidth: 1)
            )
            .opacity(isEnabled ? 1 : 0.45)
    }
}

struct MacGuardRootView: View {
    @ObservedObject var model: MacGuardViewModel
    
    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            header
            NavigationSplitView {
                List(selection: Binding<Int?>(
                    get: { model.selectedTab },
                    set: { if let value = $0 { model.selectedTab = value } }
                )) {
                    Label("Overview", systemImage: "square.grid.2x2").tag(0)
                    Label("Smart Care", systemImage: "sparkles").tag(11)
                    Label("Cleanup", systemImage: "trash").tag(12)
                    Label("Protection", systemImage: "shield.checkered").tag(13)
                    Label("Performance", systemImage: "gauge.with.dots.needle.33percent").tag(14)
                    Label("Applications", systemImage: "square.grid.2x2.fill").tag(15)
                    Label("Space Lens", systemImage: "map").tag(16)
                    Label("Cloud Cleanup", systemImage: "icloud").tag(17)
                    Label("Monitor", systemImage: "cpu").tag(18)
                    Label("Findings", systemImage: "list.bullet").tag(1)
                    Label("History", systemImage: "clock.arrow.circlepath").tag(2)
                    Label("Quarantine", systemImage: "exclamationmark.shield").tag(3)
                    Label("Allowlist", systemImage: "checkmark.shield").tag(4)
                    Label("Permissions", systemImage: "lock.shield").tag(5)
                    Label("Signatures", systemImage: "signature").tag(6)
                    Label("Reports", systemImage: "doc.text").tag(7)
                    Label("Schedule", systemImage: "calendar").tag(8)
                    Label("Settings", systemImage: "gearshape").tag(9)
                    Label("About", systemImage: "info.circle").tag(10)
                }
                .navigationTitle("MacGuard Pro")
                .frame(minWidth: 170, idealWidth: 210)
            } detail: {
                Group {
                    switch model.selectedTab {
                    case 1:
                        findingsTab()
                    case 2:
                        historyTab()
                    case 3:
                        quarantineTab()
                    case 4:
                        allowlistTab()
                    case 5:
                        permissionsTab()
                    case 6:
                        signaturesTab()
                    case 7:
                        reportsTab()
                    case 8:
                        scheduleTab()
                    case 9:
                        settingsTab()
                    case 10:
                        aboutTab()
                    case 11:
                        smartCareTab()
                    case 12:
                        cleanupTab()
                    case 13:
                        protectionTab()
                    case 14:
                        performanceTab()
                    case 15:
                        applicationsTab()
                    case 16:
                        spaceLensTab()
                    case 17:
                        cloudTab()
                    case 18:
                        monitorTab()
                    default:
                        overviewTab()
                    }
                }
                .padding(20)
            }
            statusBar
        }
        .padding(16)
        .frame(minWidth: 1000, minHeight: 680)
    }
    
    private var header: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 12) {
                ZStack {
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .fill(LinearGradient(colors: [.blue, .purple], startPoint: .topLeading, endPoint: .bottomTrailing))
                    Image(systemName: "shield.checkered")
                        .font(.system(size: 20, weight: .semibold))
                        .foregroundColor(.white)
                }
                .frame(width: 44, height: 44)
                .shadow(color: .blue.opacity(0.35), radius: 8, x: 0, y: 4)
                VStack(alignment: .leading, spacing: 1) {
                    Text("MacGuard Pro")
                        .font(.system(size: 22, weight: .bold))
                    Text("Security auditor · malware scanner · system care")
                        .font(.caption)
                        .foregroundColor(.secondary)
                }
                Spacer()
                if model.isScanning {
                    HStack(spacing: 6) {
                        ProgressView().controlSize(.small)
                        Text("Scanning…").font(.callout).foregroundColor(.secondary)
                    }
                }
            }
            HStack(spacing: 8) {
                Picker("Mode", selection: Binding(
                    get: { model.modeName },
                    set: { model.modeName = $0 }
                )) {
                    ForEach(ScanMode.allCases, id: \.self) { mode in
                        Text(mode.rawValue).tag(mode.rawValue)
                    }
                }
                .frame(width: 170)
                if model.modeName == "custom" {
                    TextField("Folder to scan", text: Binding(
                        get: { model.customPath },
                        set: { model.customPath = $0 }
                    ))
                    .frame(width: 280)
                }
                Button(action: { model.runScan() }) {
                    HStack(spacing: 6) {
                        if model.isScanning {
                            ProgressView().controlSize(.small).tint(.white)
                        } else {
                            Image(systemName: "play.fill").font(.system(size: 11, weight: .semibold))
                        }
                        Text(model.isScanning ? "Scanning…" : "Run Scan")
                            .font(.system(size: 13, weight: .semibold))
                    }
                    .padding(.horizontal, 14)
                    .padding(.vertical, 7)
                }
                .buttonStyle(PrimaryButtonStyle(tint: .blue))
                .disabled(model.isScanning)
                .keyboardShortcut(.return, modifiers: [.command, .shift])
                smallAction("Export Reports", tint: .teal) { model.exportReports() }
                    .keyboardShortcut("e", modifiers: .command)
                smallAction("Reload") { model.reload() }
                    .keyboardShortcut("r", modifiers: .command)
                Spacer()
            }
            Divider()
        }
    }
    
    private func findingsTab() -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text("Findings (\(model.filteredFindings.count) of \(model.findings.count))")
                    .bold()
                Spacer()
                Button { model.cleanThreats() } label: {
                    HStack(spacing: 6) {
                        Image(systemName: "trash.fill").font(.system(size: 12, weight: .semibold))
                        Text("Clean Threats (\(model.cleanableCount))").font(.system(size: 13, weight: .semibold))
                    }
                    .padding(.horizontal, 14).padding(.vertical, 7)
                }
                .buttonStyle(PrimaryButtonStyle(tint: .red))
                .disabled(model.cleanableCount == 0)
                    .help("Quarantine every file whose finding recommends quarantine (skips allowlisted and missing files). Reversible from the Quarantine tab.")
                Picker("Severity", selection: Binding(
                    get: { model.severityFilter?.rawValue ?? "all" },
                    set: { model.severityFilter = ThreatSeverity(rawValue: $0) }
                )) {
                    Text("All").tag("all")
                    ForEach(ThreatSeverity.allCases, id: \.self) { severity in
                        Text(severity.rawValue).tag(severity.rawValue)
                    }
                }
                .frame(width: 160)
            }
            List(model.filteredFindings, id: \.id) { finding in
                HStack(alignment: .top, spacing: 8) {
                    Circle()
                        .fill(color(for: finding.severity))
                        .frame(width: 10, height: 10)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(finding.title).bold()
                        Text("\(finding.scannerID) · \(finding.severity.rawValue) · \(finding.recommendedAction.rawValue)\(finding.isAllowlisted ? " · allowlisted" : "")")
                            .font(.caption)
                            .foregroundColor(.secondary)
                        Text(finding.detail)
                            .font(.caption)
                        if let path = finding.filePath {
                            Text(path)
                                .font(.caption)
                                .foregroundColor(.secondary)
                        }
                    }
                    Spacer()
                    VStack(spacing: 4) {
                        if finding.filePath != nil {
                            Button("Quarantine") { model.quarantineFinding(finding) }
                        }
                        if finding.sha256 != nil && !finding.isAllowlisted {
                            Button("Allowlist Hash") { model.allowlistFinding(finding) }
                        }
                    }
                }
                .padding(.vertical, 2)
            }
        }
    }
    
    private func historyTab() -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("Scan Sessions (\(model.sessions.count))").bold()
            List(model.sessions, id: \.sessionId) { session in
                VStack(alignment: .leading, spacing: 2) {
                    Text(session.sessionId.uuidString)
                        .font(.system(.body, design: .monospaced))
                    Text("\(dateText(session.startDate)) · findings=\(session.findingsCount) · status=\(session.status.rawValue) · scanners=\(session.scannerModules.joined(separator: ", "))")
                        .font(.caption)
                        .foregroundColor(.secondary)
                }
                .padding(.vertical, 2)
            }
        }
    }
    
    private func quarantineTab() -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("Quarantined Files (\(model.quarantineRecords.count))").bold()
            if model.quarantineRecords.isEmpty {
                Text("Quarantine is empty.").foregroundColor(.secondary)
            } else {
                List(model.quarantineRecords, id: \.id) { record in
                    HStack(alignment: .top, spacing: 8) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(record.originalPath ?? "?").bold()
                            Text("\(record.detectionReason) · status=\(record.status.rawValue)")
                                .font(.caption)
                                .foregroundColor(.secondary)
                            if let sha = record.sha256 {
                                Text("sha256: \(String(sha.prefix(16)))…")
                                    .font(.caption)
                                    .foregroundColor(.secondary)
                            }
                        }
                        Spacer()
                        if record.status.rawValue == "quarantined" {
                            Button("Restore") { model.restoreQuarantine(record) }
                        }
                        Button("Delete") { model.deleteQuarantine(record) }
                    }
                    .padding(.vertical, 2)
                }
            }
        }
    }
    
    private func allowlistTab() -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("Allowlist (\(model.allowlistEntries.count))").bold()
            HStack {
                TextField("Path to allowlist", text: Binding(
                    get: { model.newAllowlistPath },
                    set: { model.newAllowlistPath = $0 }
                ))
                .frame(width: 420)
                Button("Add") { model.addAllowlistPath() }
            }
            if model.allowlistEntries.isEmpty {
                Text("Allowlist is empty.").foregroundColor(.secondary)
            } else {
                List(model.allowlistEntries, id: \.id) { entry in
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(entry.path.isEmpty ? "sha256: \(entry.sha256 ?? "?")" : entry.path).bold()
                            if !entry.reason.isEmpty {
                                Text(entry.reason)
                                    .font(.caption)
                                    .foregroundColor(.secondary)
                            }
                        }
                        Spacer()
                        Button("Remove") { model.removeAllowlist(entry) }
                    }
                    .padding(.vertical, 2)
                }
            }
        }
    }
    
    private func overviewTab() -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                heroCard()
                quickActionsRow()
                LazyVGrid(columns: [
                    GridItem(.flexible(), spacing: 12),
                    GridItem(.flexible(), spacing: 12),
                    GridItem(.flexible(), spacing: 12),
                ], spacing: 12) {
                    statCard("Findings", value: "\(model.findings.count)", icon: "magnifyingglass", tint: .blue)
                    statCard("Critical + High", value: "\(model.criticalHighCount)", icon: "exclamationmark.triangle.fill", tint: .red)
                    statCard("Allowlisted", value: "\(model.allowlistedCount)", icon: "checkmark.shield", tint: .green)
                    statCard("Quarantined", value: "\(model.quarantineRecords.count)", icon: "lock.shield", tint: .orange)
                    statCard("Sessions", value: "\(model.sessions.count)", icon: "clock.arrow.circlepath", tint: .purple)
                    statCard("Signature matches", value: "\(model.signatureMatches.count)", icon: "signature", tint: .teal)
                }
                HStack(alignment: .top, spacing: 16) {
                    severityCard()
                        .frame(maxWidth: .infinity)
                    scannerCard()
                        .frame(maxWidth: .infinity)
                }
                if let session = model.sessions.first {
                    latestSessionCard(session)
                }
                Spacer(minLength: 4)
            }
            .padding(6)
        }
    }

    private func heroCard() -> some View {
        HStack(alignment: .center, spacing: 16) {
            VStack(alignment: .leading, spacing: 4) {
                Text("Your Mac at a glance")
                    .font(.system(size: 20, weight: .bold))
                    .foregroundColor(.white)
                Text(heroSummaryText)
                    .font(.system(size: 13))
                    .foregroundColor(.white.opacity(0.85))
            }
            Spacer()
            HStack(spacing: 10) {
                Button {
                    model.selectedTab = 11
                    model.runSmartCare()
                } label: {
                    HStack(spacing: 6) {
                        if model.isBusy("smartcare") {
                            ProgressView().controlSize(.small).tint(.white)
                        } else {
                            Image(systemName: "sparkles").font(.system(size: 12, weight: .semibold))
                        }
                        Text(model.isBusy("smartcare") ? "Running…" : "Smart Care")
                            .font(.system(size: 13, weight: .semibold))
                    }
                    .padding(.horizontal, 14).padding(.vertical, 8)
                    .background(Color.black.opacity(0.20))
                    .foregroundColor(.white)
                    .cornerRadius(10)
                    .overlay(RoundedRectangle(cornerRadius: 10).stroke(Color.white.opacity(0.45), lineWidth: 1))
                    .shadow(color: .black.opacity(0.18), radius: 4, x: 0, y: 2)
                }
                .disabled(model.isBusy("smartcare"))
                Button {
                    model.runScan()
                } label: {
                    HStack(spacing: 6) {
                        if model.isScanning {
                            ProgressView().controlSize(.small).tint(.blue)
                        } else {
                            Image(systemName: "play.fill").font(.system(size: 11, weight: .semibold))
                        }
                        Text(model.isScanning ? "Scanning…" : "Run Scan")
                            .font(.system(size: 13, weight: .semibold))
                    }
                    .padding(.horizontal, 14).padding(.vertical, 8)
                    .background(Color.white)
                    .foregroundColor(.blue)
                    .cornerRadius(10)
                }
                .disabled(model.isScanning)
            }
        }
        .padding(20)
        .background(
            LinearGradient(colors: [.blue, .indigo, .purple],
                           startPoint: .topLeading, endPoint: .bottomTrailing)
        )
        .cornerRadius(16)
        .shadow(color: .blue.opacity(0.30), radius: 12, x: 0, y: 6)
    }

    private var heroSummaryText: String {
        var parts: [String] = []
        parts.append("\(model.findings.count) finding(s)")
        if model.criticalHighCount > 0 {
            parts.append("\(model.criticalHighCount) critical/high")
        }
        if let session = model.sessions.first {
            parts.append("last scan \(dateText(session.startDate))")
        }
        return parts.isEmpty ? "Run a scan to see your security posture." : parts.joined(separator: " · ")
    }

    private func quickActionsRow() -> some View {
        LazyVGrid(columns: [
            GridItem(.flexible(), spacing: 12),
            GridItem(.flexible(), spacing: 12),
            GridItem(.flexible(), spacing: 12),
            GridItem(.flexible(), spacing: 12),
        ], spacing: 12) {
            quickActionCard("Smart Care", "Full health check", icon: "sparkles", tint: .purple, tab: 11)
            quickActionCard("Cleanup", "Caches & clutter", icon: "trash.fill", tint: .orange, tab: 12)
            quickActionCard("Protection", "Malware engine", icon: "shield.checkered", tint: .blue, tab: 13)
            quickActionCard("Performance", "Startup & memory", icon: "gauge.with.dots.needle.33percent", tint: .green, tab: 14)
        }
    }

    private func quickActionCard(_ title: String, _ subtitle: String, icon: String, tint: Color, tab: Int) -> some View {
        Button { model.selectedTab = tab } label: {
            HStack(spacing: 10) {
                Image(systemName: icon)
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundColor(.white)
                    .frame(width: 36, height: 36)
                    .background(LinearGradient(colors: [tint, tint.opacity(0.75)], startPoint: .top, endPoint: .bottom))
                    .cornerRadius(10)
                VStack(alignment: .leading, spacing: 1) {
                    Text(title).font(.system(size: 14, weight: .semibold)).foregroundColor(.primary)
                    Text(subtitle).font(.caption).foregroundColor(.secondary)
                }
                Spacer()
                Image(systemName: "chevron.right").font(.system(size: 11, weight: .semibold)).foregroundColor(.secondary.opacity(0.6))
            }
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(cardBackground())
            .cornerRadius(14)
            .shadow(color: .black.opacity(0.06), radius: 8, x: 0, y: 2)
        }
        .buttonStyle(.plain)
    }
    
    private func statCard(_ label: String, value: String, icon: String, tint: Color) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Image(systemName: icon)
                .font(.system(size: 15, weight: .semibold))
                .foregroundColor(.white)
                .frame(width: 38, height: 38)
                .background(LinearGradient(colors: [tint, tint.opacity(0.72)], startPoint: .top, endPoint: .bottom))
                .cornerRadius(11)
                .shadow(color: tint.opacity(0.30), radius: 5, x: 0, y: 2)
            Text(value)
                .font(.system(size: 28, weight: .bold))
                .lineLimit(1)
                .minimumScaleFactor(0.6)
            Text(label)
                .font(.caption.weight(.medium))
                .foregroundColor(.secondary)
                .lineLimit(1)
                .minimumScaleFactor(0.7)
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(cardBackground())
        .shadow(color: .black.opacity(0.06), radius: 8, x: 0, y: 2)
    }
    
    private func severityCard() -> some View {
        let maxCount = max(model.severityCounts.values.max() ?? 0, 1)
        let total = max(model.findings.count, 1)
        return VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("Findings by severity").font(.headline)
                Spacer()
                Text("\(model.findings.count) total").font(.caption).foregroundColor(.secondary)
            }
            if model.findings.isEmpty {
                Text("No findings yet. Run a scan to populate this dashboard.")
                    .foregroundColor(.secondary)
            } else {
                ForEach(ThreatSeverity.allCases, id: \.self) { severity in
                    let count = model.severityCounts[severity, default: 0]
                    HStack(spacing: 10) {
                        Circle()
                            .fill(color(for: severity))
                            .frame(width: 9, height: 9)
                        Text(severity.rawValue)
                            .font(.callout)
                            .frame(width: 66, alignment: .leading)
                        progressBar(fraction: Double(count) / Double(maxCount), tint: color(for: severity))
                            .frame(height: 8)
                        Text("\(count)")
                            .font(.system(.callout, design: .monospaced))
                            .frame(width: 34, alignment: .trailing)
                        Text("\(count * 100 / total)%")
                            .font(.caption.monospacedDigit())
                            .foregroundColor(.secondary)
                            .frame(width: 36, alignment: .trailing)
                    }
                }
            }
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(cardBackground())
        .shadow(color: .black.opacity(0.06), radius: 8, x: 0, y: 2)
    }
    
    private func scannerCard() -> some View {
        let maxCount = max(model.scannerCounts.map(\.count).max() ?? 0, 1)
        return VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("Top scanners").font(.headline)
                Spacer()
                Text("\(model.scannerCounts.count) active").font(.caption).foregroundColor(.secondary)
            }
            if model.scannerCounts.isEmpty {
                Text("No scanner results yet.")
                    .foregroundColor(.secondary)
            } else {
                ForEach(model.scannerCounts.prefix(8)) { entry in
                    HStack(spacing: 10) {
                        Text(entry.name)
                            .font(.callout)
                            .lineLimit(1)
                            .frame(width: 150, alignment: .leading)
                        progressBar(fraction: Double(entry.count) / Double(maxCount), tint: .indigo)
                            .frame(height: 7)
                        Text("\(entry.count)")
                            .font(.system(.callout, design: .monospaced))
                            .foregroundColor(.secondary)
                            .frame(width: 34, alignment: .trailing)
                    }
                }
            }
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(cardBackground())
        .shadow(color: .black.opacity(0.06), radius: 8, x: 0, y: 2)
    }
    
    private func latestSessionCard(_ session: ScanSession) -> some View {
        HStack(spacing: 12) {
            Image(systemName: "clock.arrow.circlepath")
                .font(.system(size: 16, weight: .semibold))
                .foregroundColor(.white)
                .frame(width: 38, height: 38)
                .background(LinearGradient(colors: [.purple, .purple.opacity(0.72)], startPoint: .top, endPoint: .bottom))
                .cornerRadius(11)
            VStack(alignment: .leading, spacing: 2) {
                Text("Latest session").font(.headline)
                Text("\(String(session.sessionId.uuidString.prefix(8)).uppercased()) · \(dateText(session.startDate))")
                    .font(.subheadline)
                    .foregroundColor(.secondary)
            }
            Spacer()
            VStack(alignment: .trailing, spacing: 4) {
                Text("\(session.findingsCount) findings").font(.subheadline).bold()
                Text("\(session.scannerModules.count) scanner(s)").font(.caption).foregroundColor(.secondary)
            }
            sessionStatusPill(session.status.rawValue)
        }
        .padding(16)
        .frame(maxWidth: .infinity)
        .background(cardBackground())
        .shadow(color: .black.opacity(0.06), radius: 8, x: 0, y: 2)
    }

    private func sessionStatusPill(_ status: String) -> some View {
        let lower = status.lowercased()
        let tint: Color = lower.contains("fail") || lower.contains("error") ? .red
            : lower.contains("run") ? .blue
            : lower.contains("complet") || lower.contains("success") || lower.contains("done") ? .green
            : .secondary
        return Text(status)
            .font(.caption2.weight(.semibold))
            .foregroundColor(.white)
            .padding(.horizontal, 8)
            .padding(.vertical, 3)
            .background(Capsule().fill(tint))
    }
    
    private func cardBackground() -> some View {
        RoundedRectangle(cornerRadius: 14, style: .continuous)
            .fill(LinearGradient(
                colors: [Color(nsColor: .controlBackgroundColor), Color(nsColor: .windowBackgroundColor)],
                startPoint: .top, endPoint: .bottom))
            .overlay(
                RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .stroke(Color(nsColor: .separatorColor).opacity(0.55), lineWidth: 1)
            )
    }
    
    private func permissionsTab() -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Permissions").font(.title2).bold()
            Text("Full Disk Access (heuristic): \(model.hasFullDiskAccess ? "likely granted" : "NOT granted")")
            if !model.hasFullDiskAccess {
                Text("Grant in System Settings → Privacy & Security → Full Disk Access, then restart. The per-path list below shows what this process can actually read.")
                    .font(.caption)
                    .foregroundColor(.secondary)
            }
            Button("Open Full Disk Access Settings") { model.openFullDiskSettings() }
            Text("Scan-path readability").bold()
            List(model.pathStatuses) { status in
                HStack {
                    Text(status.readable ? "OK" : "NO")
                        .foregroundColor(status.readable ? .green : .red)
                        .frame(width: 30, alignment: .leading)
                    Text(status.path).font(.system(.body, design: .monospaced))
                }
            }
            Text("Heuristic only: readability depends on TCC grants for the terminal or app launching MacGuard Pro.")
                .font(.caption)
                .foregroundColor(.secondary)
        }
    }
    
    private func signaturesTab() -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Threat Signatures").font(.title2).bold()
            Text("\(model.signatureCount) signature(s) loaded (bundled + downloaded feed, duplicates by id skipped)")
                .foregroundColor(.secondary)
            if model.signatureMatches.isEmpty {
                Text("No signature matches against current findings.").foregroundColor(.secondary)
            } else {
                Text("Matches (\(model.signatureMatches.count))").bold()
                List(model.signatureMatches) { match in
                    HStack(alignment: .top, spacing: 8) {
                        Circle()
                            .fill(color(for: match.severity))
                            .frame(width: 10, height: 10)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(match.name).bold()
                            Text("\(match.findingTitle) · \(match.scannerID) · \(match.severity.rawValue)")
                                .font(.caption)
                                .foregroundColor(.secondary)
                        }
                    }
                    .padding(.vertical, 2)
                }
            }
            Text("Download more signatures from the CLI: MacGuardProCLI signatures update <url>")
                .font(.caption)
                .foregroundColor(.secondary)
            Spacer()
        }
    }
    
    private func reportsTab() -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Reports").font(.title2).bold()
            Text("\(model.findings.count) finding(s) ready to export. Files are written to ~/Downloads/MacGuardProReports/.")
                .foregroundColor(.secondary)
            HStack(spacing: 10) {
                Button("Export JSON") { model.exportToDownloads(format: .json) }
                Button("Export CSV") { model.exportToDownloads(format: .csv) }
                Button("Export PDF") { model.exportToDownloads(format: .pdf) }
            }
            Text("The CLI `export [format]` writes the same reports to the current directory, and the header Export Reports button writes all three formats there too.")
                .font(.caption)
                .foregroundColor(.secondary)
            Spacer()
        }
    }
    
    private func scheduleTab() -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Schedule").font(.title2).bold()
            Text("LaunchAgent plist: \\(launchAgentStatus)")
            Text(model.launchAgentPath)
                .font(.system(.body, design: .monospaced))
                .foregroundColor(.secondary)
            Button("Write LaunchAgent Plist") { model.installLaunchAgent() }
            Text("The plist schedules a daily 02:00 scan. It is written but not loaded automatically; to activate it:")
                .font(.caption)
                .foregroundColor(.secondary)
            Text("launchctl bootstrap gui/$(id -u) \\(model.launchAgentPath)")
                .font(.system(.caption, design: .monospaced))
            Text("For ad-hoc timers without a daemon, use the CLI: MacGuardProCLI schedule <seconds> [mode] [path]")
                .font(.caption)
                .foregroundColor(.secondary)
            Spacer()
        }
    }
    
    private var launchAgentStatus: String {
        model.launchAgentInstalled ? "installed (on disk)" : "not installed"
    }
    
    private func settingsTab() -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Settings").font(.title2).bold()
            HStack(spacing: 8) {
                TextField("Key", text: Binding(
                    get: { model.newSettingKey },
                    set: { model.newSettingKey = $0 }
                ))
                .frame(width: 220)
                TextField("Value", text: Binding(
                    get: { model.newSettingValue },
                    set: { model.newSettingValue = $0 }
                ))
                .frame(width: 280)
                Button("Save") { model.saveSetting() }
            }
            if model.settingsEntries.isEmpty {
                Text("No settings stored.").foregroundColor(.secondary)
            } else {
                List(model.settingsEntries, id: \.id) { entry in
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(entry.key).bold()
                            Text(entry.value)
                        }
                        Spacer()
                        Text(dateText(entry.updatedAt))
                            .font(.caption)
                            .foregroundColor(.secondary)
                        Button("Delete") { model.deleteSetting(entry) }
                    }
                    .padding(.vertical, 2)
                }
            }
            Spacer()
        }
    }
    
    private func errorsSection() -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Errors & Diagnostics").font(.headline)
            Text("Recent problems encountered while running scans and actions. Copy or save this report to share with the developer.")
                .font(.caption)
                .foregroundColor(.secondary)
            if model.errorLog.isEmpty {
                Text("No errors recorded this session.").foregroundColor(.secondary)
            } else {
                VStack(alignment: .leading, spacing: 3) {
                    ForEach(Array(model.errorLog.enumerated()), id: \.offset) { entry in
                        Text(entry.element)
                            .font(.system(.caption, design: .monospaced))
                            .foregroundColor(.red)
                            .textSelection(.enabled)
                    }
                }
            }
            HStack(spacing: 8) {
                Button("Copy Error Report") { model.copyErrorReport() }
                Button("Save Report") { model.saveErrorReport() }
                if !model.errorLog.isEmpty {
                    Button("Clear") { model.errorLog.removeAll() }
                }
            }
        }
        .frame(maxWidth: 640, alignment: .leading)
    }
    
    private func aboutTab() -> some View {
        VStack(alignment: .leading, spacing: 14) {
                Text("About MacGuard Pro").font(.title2).bold()
                Text("Version 1.0.3")
                Text("macOS malware scanner and security auditor: 11 scanners (files, processes, network, startup, code signing, credentials, Node, PHP, Docker, WordPress, system audit) with quarantine, allowlisting, hash/path suppression, threat-signature matching, and JSON/CSV/PDF reporting.")
                    .frame(maxWidth: 640, alignment: .leading)
                developerCard()
                errorsSection()
                VStack(alignment: .leading, spacing: 4) {
                    Text("Data: \(model.findings.count) findings · \(model.sessions.count) sessions · \(model.quarantineRecords.count) quarantined · \(model.allowlistEntries.count) allowlist entries · \(model.signatureCount) signatures")
                    Text("Storage: ~/Library/Application Support/MacGuardPro/")
                    Text("Full Disk Access is required for complete scans — see the Permissions tab.")
                }
                .foregroundColor(.secondary)
                Spacer(minLength: 8)
        }
        .padding(6)
    }
    
    private var developerAvatar: some View {
        Group {
            if let data = DeveloperInfo.photoData, let image = NSImage(data: data) {
                Image(nsImage: image)
                    .resizable()
                    .scaledToFill()
            } else {
                Image(systemName: "person.crop.circle.fill")
                    .resizable()
                    .scaledToFit()
                    .foregroundColor(.secondary)
                    .padding(18)
                    .background(Color.secondary.opacity(0.12))
            }
        }
        .frame(width: 108, height: 108)
        .clipShape(Circle())
        .overlay(Circle().stroke(Color.primary.opacity(0.14), lineWidth: 1))
        .shadow(color: .black.opacity(0.15), radius: 8, x: 0, y: 3)
    }
    
    private func developerCard() -> some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .top, spacing: 16) {
                developerAvatar
                VStack(alignment: .leading, spacing: 5) {
                    Text(DeveloperInfo.name)
                        .font(.system(size: 24, weight: .semibold))
                    Text(DeveloperInfo.tagline)
                        .foregroundColor(.secondary)
                    Text(DeveloperInfo.focus)
                        .font(.caption)
                        .foregroundColor(.secondary)
                    HStack(spacing: 8) {
                        Text("🏆 " + DeveloperInfo.experience)
                            .font(.caption.weight(.semibold))
                            .foregroundColor(.orange)
                            .padding(.horizontal, 9)
                            .padding(.vertical, 4)
                            .background(Capsule().fill(Color.orange.opacity(0.15)))
                        HStack(spacing: 5) {
                            Circle().fill(Color.green).frame(width: 7, height: 7)
                            Text(DeveloperInfo.availability)
                                .font(.caption.weight(.semibold))
                                .foregroundColor(.green)
                        }
                        .padding(.horizontal, 9)
                        .padding(.vertical, 4)
                        .background(Capsule().fill(Color.green.opacity(0.14)))
                    }
                    .padding(.top, 4)
                }
            }
            Text(DeveloperInfo.bio)
                .frame(maxWidth: 600, alignment: .leading)
            HStack(spacing: 10) {
                ForEach(Array(DeveloperInfo.stats.enumerated()), id: \.offset) { entry in
                    VStack(spacing: 2) {
                        Text(entry.element.value).font(.system(size: 20, weight: .bold))
                        Text(entry.element.label).font(.caption).foregroundColor(.secondary)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 10)
                    .background(RoundedRectangle(cornerRadius: 10, style: .continuous).fill(Color.secondary.opacity(0.09)))
                }
            }
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 8) {
                    ForEach(DeveloperInfo.skills.prefix(4), id: \.self) { skillChip($0) }
                }
                HStack(spacing: 8) {
                    ForEach(DeveloperInfo.skills.dropFirst(4), id: \.self) { skillChip($0) }
                }
            }
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 8) {
                    ForEach(DeveloperInfo.links.prefix(3), id: \.url) { developerLinkButton($0) }
                }
                HStack(spacing: 8) {
                    ForEach(DeveloperInfo.links.dropFirst(3), id: \.url) { developerLinkButton($0) }
                }
            }
        }
        .padding(20)
        .frame(maxWidth: 640, alignment: .leading)
        .background(cardBackground())
        .shadow(color: .black.opacity(0.05), radius: 8, x: 0, y: 2)
    }
    
    private func skillChip(_ skill: String) -> some View {
        Text(skill)
            .font(.caption.weight(.medium))
            .foregroundColor(.blue)
            .padding(.horizontal, 10)
            .padding(.vertical, 5)
            .background(Capsule().fill(Color.blue.opacity(0.12)))
    }
    
    private func developerLinkButton(_ link: DeveloperInfo.Link) -> some View {
        Button(link.title) {
            if let url = URL(string: link.url) {
                NSWorkspace.shared.open(url)
            }
        }
        .buttonStyle(.bordered)
        .controlSize(.small)
    }
    
    // MARK: - Shared helpers for the new tabs

    private func tabHeader(_ title: String, _ subtitle: String) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(title).font(.system(size: 28, weight: .bold))
            Text(subtitle).font(.subheadline).foregroundColor(.secondary)
            Divider().padding(.top, 4)
        }
    }

    private func primaryButton(_ title: String, icon: String, featureID: String, tint: Color = .blue, action: @escaping () -> Void) -> some View {
        let busy = model.isBusy(featureID)
        return Button(action: action) {
            HStack(spacing: 6) {
                if busy {
                    ProgressView().controlSize(.small).tint(.white)
                } else {
                    Image(systemName: icon).font(.system(size: 12, weight: .semibold))
                }
                Text(title).font(.system(size: 13, weight: .semibold))
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 7)
        }
        .buttonStyle(PrimaryButtonStyle(tint: tint))
        .disabled(busy)
    }

    private func smallAction(_ title: String, tint: Color = .blue, action: @escaping () -> Void) -> some View {
        Button(title, action: action)
            .buttonStyle(SmallButtonStyle(tint: tint))
    }

    private func progressBar(fraction: Double, tint: Color) -> some View {
        GeometryReader { geo in
            ZStack(alignment: .leading) {
                RoundedRectangle(cornerRadius: 4).fill(Color.secondary.opacity(0.15))
                RoundedRectangle(cornerRadius: 4).fill(tint)
                    .frame(width: geo.size.width * min(max(fraction, 0), 1))
            }
        }
        .frame(height: 8)
    }

    private func sectionTitle(_ title: String) -> some View {
        Text(title).font(.headline).padding(.top, 6)
    }

    // MARK: - Smart Care (11)

    private func smartCareTab() -> some View {
        VStack(alignment: .leading, spacing: 16) {
            tabHeader("Smart Care", "One flow: malware scan, cleanup, duplicates, browsers, startup and system health.")
            HStack(spacing: 10) {
                primaryButton("Run Smart Care", icon: "sparkles", featureID: "smartcare") { model.runSmartCare() }
                if model.isBusy("smartcare") {
                    Text("Working — this can take a few minutes on a large disk…").foregroundColor(.secondary)
                }
            }
            if let report = model.smartCareReport {
                VStack(alignment: .leading, spacing: 14) {
                    HStack(spacing: 16) {
                        ZStack {
                            Circle().stroke(Color.secondary.opacity(0.18), lineWidth: 10)
                            Circle()
                                .trim(from: 0, to: CGFloat(report.healthScore) / 100)
                                .stroke(healthTint(report.healthScore), style: StrokeStyle(lineWidth: 10, lineCap: .round))
                                .rotationEffect(.degrees(-90))
                            VStack(spacing: 0) {
                                Text("\(report.healthScore)").font(.system(size: 26, weight: .bold))
                                Text(report.healthLabel).font(.caption).foregroundColor(.secondary)
                            }
                        }
                        .frame(width: 92, height: 92)
                        VStack(alignment: .leading, spacing: 5) {
                            Text("Last run \(dateText(report.startedAt))").font(.headline)
                            Text("\(report.malwareFindings) malware finding(s) · \(report.criticalHighFindings) critical/high")
                            Text("Reclaimable: \(FileSizeHelper.formatted(report.totalReclaimableBytes)) (cleanable \(FileSizeHelper.formatted(report.cleanupBytes)), duplicates \(FileSizeHelper.formatted(report.duplicateBytes)), browser caches \(FileSizeHelper.formatted(report.browserCacheBytes)))")
                                .foregroundColor(.secondary)
                        }
                    }
                    LazyVGrid(columns: [
                        GridItem(.flexible(), spacing: 12),
                        GridItem(.flexible(), spacing: 12),
                        GridItem(.flexible(), spacing: 12),
                    ], spacing: 12) {
                        statCard("Malware findings", value: "\(report.malwareFindings)", icon: "shield.lefthalf.filled", tint: .red)
                        statCard("Cleanup items", value: "\(report.cleanupItemCount)", icon: "trash", tint: .orange)
                        statCard("Duplicate groups", value: "\(report.duplicateGroups)", icon: "doc.on.doc", tint: .blue)
                        statCard("Startup items loaded", value: "\(report.loadedStartupCount)/\(report.startupItemCount)", icon: "power", tint: .purple)
                        statCard("Memory used", value: "\(Int(report.memoryPercent))%", icon: "memorychip", tint: .teal)
                        statCard("Disk free", value: FileSizeHelper.formatted(report.diskFreeBytes), icon: "internaldrive", tint: .green)
                    }
                    HStack(spacing: 8) {
                        smallAction("Review Cleanup") { model.selectedTab = 12 }
                        smallAction("Open Protection") { model.selectedTab = 13 }
                        smallAction("Check Updates") { model.selectedTab = 15; model.checkForAppUpdates() }
                        smallAction("View Space") { model.selectedTab = 16; model.loadSpaceLens() }
                    }
                }
                .padding(18)
                .background(cardBackground())
                .shadow(color: .black.opacity(0.05), radius: 8, x: 0, y: 2)
            } else {
                Text("No Smart Care run yet this session. It runs a malware scan, then measures cleanup, duplicates and browser caches, and scores overall health.")
                    .foregroundColor(.secondary)
            }
            Spacer(minLength: 4)
        }
        .padding(6)
    }

    private func healthTint(_ score: Int) -> Color {
        switch score {
        case 90...: return .green
        case 70..<90: return .teal
        case 40..<70: return .orange
        default: return .red
        }
    }

    // MARK: - Cleanup (12): clutter categories, duplicates, similar images, browsers

    private func cleanupTab() -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                tabHeader("Cleanup", "System caches, app caches, logs, broken downloads, language files and leftover app data. Items are moved to Trash — never hard-deleted — and can be revealed in Finder first.")
                HStack(spacing: 10) {
                    primaryButton("Scan Cleanup", icon: "sparkles", featureID: "cleanup-scan") { model.scanCleanup() }
                    Stepper("Minimum: \(Int(model.cleanupMinSizeMB)) MB", value: Binding(
                        get: { model.cleanupMinSizeMB },
                        set: { model.cleanupMinSizeMB = $0 }
                    ), in: 0...100, step: 1)
                    .frame(width: 200)
                    if !model.cleanupItems.isEmpty {
                        let total = model.cleanupItems.reduce(Int64(0)) { $0 + $1.sizeBytes }
                        Text("\(model.cleanupItems.count) item(s) · \(FileSizeHelper.formatted(total))")
                            .foregroundColor(.secondary)
                        smallAction("Clean All", tint: .red) { model.cleanCleanupItems(model.cleanupItems) }
                    }
                }
                if model.cleanupItems.isEmpty {
                    Text("No cleanup scan results yet.").foregroundColor(.secondary)
                } else {
                    VStack(alignment: .leading, spacing: 8) {
                        ForEach(model.cleanupItems.prefix(60)) { item in
                            HStack(spacing: 10) {
                                Image(systemName: item.category.symbol).foregroundColor(.orange)
                                VStack(alignment: .leading, spacing: 1) {
                                    Text((item.path as NSString).lastPathComponent).lineLimit(1)
                                    Text("\(item.category.rawValue) — \(item.detail)").font(.caption).foregroundColor(.secondary).lineLimit(1)
                                    Text(item.path).font(.caption2).foregroundColor(.secondary).lineLimit(1)
                                }
                                Spacer()
                                Text(item.sizeText).font(.callout).monospacedDigit()
                                smallAction("Finder") { model.revealInFinder(item.path) }
                                smallAction("Clean", tint: .red) { model.cleanCleanupItems([item]) }
                            }
                            .padding(10)
                            .background(cardBackground())
                        }
                        if model.cleanupItems.count > 60 {
                            Text("…and \(model.cleanupItems.count - 60) more (raise minimum size or clean in batches)").foregroundColor(.secondary)
                        }
                    }
                }

                sectionTitle("Duplicate Files")
                Text("Exact duplicates (SHA-256) in your home folders. Removing copies keeps the first file and trashes the rest.")
                HStack(spacing: 10) {
                    TextField("Folders (comma-separated, blank = Downloads/Documents/Desktop/Pictures/Movies/Music)",
                              text: Binding(get: { model.duplicateRootsText }, set: { model.duplicateRootsText = $0 }))
                    primaryButton("Find Duplicates", icon: "doc.on.doc", featureID: "duplicates") { model.scanDuplicates() }
                }
                if model.duplicateGroups.isEmpty {
                    Text("No duplicates found (or not scanned yet).").foregroundColor(.secondary)
                } else {
                    VStack(alignment: .leading, spacing: 8) {
                        ForEach(model.duplicateGroups.prefix(25)) { group in
                            HStack(spacing: 10) {
                                Image(systemName: "doc.on.doc").foregroundColor(.blue)
                                VStack(alignment: .leading, spacing: 1) {
                                    Text("\(group.paths.count) copies · \(group.sizeText) each · \(FileSizeHelper.formatted(group.reclaimableBytes)) reclaimable").font(.callout)
                                    Text(group.paths.joined(separator: "\n")).font(.caption2).foregroundColor(.secondary).lineLimit(3)
                                }
                                Spacer()
                                smallAction("Remove Copies", tint: .red) { model.removeDuplicateCopies(group: group) }
                            }
                            .padding(10)
                            .background(cardBackground())
                        }
                    }
                }

                sectionTitle("My Clutter & Similar Images")
                HStack(spacing: 10) {
                    primaryButton("Scan Clutter", icon: "magnifyingglass", featureID: "clutter") { model.scanClutter() }
                    if !model.clutterItems.isEmpty {
                        Text("\(model.clutterItems.count) large/old file(s)").foregroundColor(.secondary)
                    }
                }
                VStack(alignment: .leading, spacing: 8) {
                    ForEach(model.clutterItems.prefix(30)) { item in
                        HStack(spacing: 10) {
                            Image(systemName: "externaldrive.badge.questionmark").foregroundColor(.purple)
                            VStack(alignment: .leading, spacing: 1) {
                                Text((item.path as NSString).lastPathComponent).lineLimit(1)
                                Text("\(item.note) \(item.modified.map { "· " + dateText($0) } ?? "")").font(.caption).foregroundColor(.secondary).lineLimit(1)
                            }
                            Spacer()
                            Text(item.sizeText).monospacedDigit()
                            smallAction("Finder") { model.revealInFinder(item.path) }
                            smallAction("Trash", tint: .red) { model.removeClutter(item: item) }
                        }
                        .padding(10)
                        .background(cardBackground())
                    }
                    ForEach(model.similarImageGroups.prefix(15)) { group in
                        HStack(spacing: 10) {
                            Image(systemName: "photo.on.rectangle.angled").foregroundColor(.pink)
                            VStack(alignment: .leading, spacing: 1) {
                                Text("\(group.paths.count) similar images (\(group.key))").font(.callout)
                                Text(group.paths.joined(separator: "\n")).font(.caption2).foregroundColor(.secondary).lineLimit(3)
                            }
                            Spacer()
                            smallAction("Finder") { model.revealInFinder(group.paths.first ?? "") }
                        }
                        .padding(10)
                        .background(cardBackground())
                    }
                }

                sectionTitle("Browser Cleanup")
                HStack(spacing: 10) {
                    primaryButton("Inspect Browsers", icon: "safari", featureID: "browsers") { model.scanBrowsers() }
                    Toggle("Also clear history", isOn: Binding(
                        get: { model.clearBrowserHistory },
                        set: { model.clearBrowserHistory = $0 }
                    ))
                    Text("Passwords, bookmarks and cookies are never touched. Quit the browser before cleaning history.").font(.caption).foregroundColor(.secondary)
                }
                VStack(alignment: .leading, spacing: 8) {
                    ForEach(model.browserFootprints) { footprint in
                        HStack(spacing: 10) {
                            Image(systemName: "globe").foregroundColor(.teal)
                            VStack(alignment: .leading, spacing: 1) {
                                Text(footprint.browser).font(.callout)
                                Text("Cache \(footprint.cacheText)\(footprint.historyBytes > 0 ? " · History \(footprint.historyText)" : "")")
                                    .font(.caption).foregroundColor(.secondary)
                            }
                            Spacer()
                            smallAction("Clean", tint: .red) { model.cleanBrowser(footprint) }
                        }
                        .padding(10)
                        .background(cardBackground())
                    }
                    if model.browserFootprints.isEmpty {
                        Text("No supported browsers detected yet.").foregroundColor(.secondary)
                    }
                }
                Spacer(minLength: 8)
            }
            .padding(6)
        }
    }

    // MARK: - Protection / Moonlock-style engine (13)

    private func protectionTab() -> some View {
        VStack(alignment: .leading, spacing: 16) {
            tabHeader("Protection", "Moonlock-style engine: adware, ransomware, keyloggers and other macOS threats, plus privacy tools.")
            HStack(spacing: 10) {
                Picker("Scan type", selection: Binding(
                    get: { model.protectionModeName },
                    set: { model.protectionModeName = $0 }
                )) {
                    Text("Quick").tag("quick")
                    Text("Normal").tag("full")
                    Text("Deep").tag("deep")
                }
                .pickerStyle(.segmented)
                .frame(width: 320)
                Button {
                    model.runProtectionScan()
                } label: {
                    HStack(spacing: 6) {
                        if model.isScanning {
                            ProgressView().controlSize(.small).tint(.white)
                        } else {
                            Image(systemName: "shield.checkered").font(.system(size: 12, weight: .semibold))
                        }
                        Text(model.isScanning ? "Scanning…" : "Run Protection Scan")
                            .font(.system(size: 13, weight: .semibold))
                    }
                    .padding(.horizontal, 14).padding(.vertical, 7)
                }
                .buttonStyle(PrimaryButtonStyle(tint: .blue))
                .disabled(model.isScanning)
            }
            Text("Quick focuses on common locations; Normal is the full system sweep; Deep runs every scanner including credential, process and network inspection. Results land in the Findings tab.")
                .foregroundColor(.secondary)
            LazyVGrid(columns: [
                GridItem(.flexible(), spacing: 12),
                GridItem(.flexible(), spacing: 12),
            ], spacing: 12) {
                protectionCard(icon: "opticaldiscdrive", tint: .orange, title: "Adware & PUPs",
                               body: "FileScanner + StartupInspector flag adware bundles, sponsored helpers and suspicious launch items.")
                protectionCard(icon: "lock.trianglebadge.exclamationmark", tint: .red, title: "Ransomware",
                               body: "FileScanner watches Downloads/Desktop/Documents for mass-encryption precursors and webshell-style droppers.")
                protectionCard(icon: "keyboard", tint: .purple, title: "Keyloggers & Stealers",
                               body: "ProcessInspector + CredentialScanner hunt unknown background processes and leaked API keys.")
                protectionCard(icon: "network.badge.shield.half.filled", tint: .blue, title: "Network Threats",
                               body: "NetworkMonitor surfaces unexpected listeners and exfiltration-style connections.")
            }
            sectionTitle("Privacy Tools")
            HStack(spacing: 8) {
                smallAction("Clear Browsing Traces") { model.selectedTab = 12; model.scanBrowsers() }
                smallAction("Manage App Permissions") { model.selectedTab = 5 }
                smallAction("Review Findings") { model.selectedTab = 1 }
                smallAction("Clean Threats") { model.selectedTab = 1 }
            }
            Text("Findings \(model.findings.count) · Critical/High \(model.criticalHighCount) · Cleanable now: \(model.cleanableCount) (one click from the Findings tab)")
                .foregroundColor(.secondary)
            Spacer(minLength: 4)
        }
        .padding(6)
    }

    private func protectionCard(icon: String, tint: Color, title: String, body: String) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Image(systemName: icon).font(.system(size: 16, weight: .semibold)).foregroundColor(tint)
                .frame(width: 32, height: 32).background(tint.opacity(0.14)).cornerRadius(8)
            Text(title).font(.headline)
            Text(body).font(.subheadline).foregroundColor(.secondary)
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(cardBackground())
        .shadow(color: .black.opacity(0.05), radius: 8, x: 0, y: 2)
    }

    // MARK: - Performance (14): startup items, maintenance, snapshot

    private func performanceTab() -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                tabHeader("Performance", "Background and login items, memory relief and maintenance tasks (DNS cache, disk check, empty Trash).")
                HStack(spacing: 10) {
                    primaryButton("Load Startup Items", icon: "power", featureID: "startup") { model.loadStartupItems() }
                    primaryButton("Run All Maintenance", icon: "wrench.and.screwdriver", featureID: "maintenance-all") { model.runAllMaintenance() }
                    smallAction("Refresh Snapshot") { model.refreshSystemSnapshot() }
                    if let snap = model.systemSnapshot {
                        Text("CPU \(Int(snap.cpuPercent))% · Memory \(Int(snap.memoryPercent))% (\(snap.memoryPressure)) · Disk free \(FileSizeHelper.formatted(snap.freeDiskBytes))")
                            .foregroundColor(.secondary)
                    }
                }

                sectionTitle("Maintenance")
                LazyVGrid(columns: [
                    GridItem(.flexible(), spacing: 12),
                    GridItem(.flexible(), spacing: 12),
                    GridItem(.flexible(), spacing: 12),
                    GridItem(.flexible(), spacing: 12),
                ], spacing: 12) {
                    maintenanceCard("Empty Trash", icon: "trash.fill", tint: .red, detail: "Permanently empties ~/.Trash", featureID: "maintenance-Empty Trash") { model.runMaintenanceAction("Empty Trash") }
                    maintenanceCard("Flush DNS Cache", icon: "network", tint: .blue, detail: "dscacheutil + mDNSResponder", featureID: "maintenance-Flush DNS Cache") { model.runMaintenanceAction("Flush DNS Cache") }
                    maintenanceCard("Verify Disk", icon: "internaldrive", tint: .green, detail: "diskutil verifyVolume /", featureID: "maintenance-Verify Disk Permissions") { model.runMaintenanceAction("Verify Disk Permissions") }
                    maintenanceCard("Free Memory", icon: "memorychip.fill", tint: .purple, detail: "sync + purge inactive RAM", featureID: "maintenance-Free Memory") { model.runMaintenanceAction("Free Memory") }
                }
                VStack(alignment: .leading, spacing: 4) {
                    ForEach(model.maintenanceResults.prefix(6), id: \.action) { result in
                        HStack(spacing: 8) {
                            Image(systemName: result.success ? "checkmark.circle.fill" : "exclamationmark.circle.fill")
                                .foregroundColor(result.success ? .green : .orange)
                            Text("\(result.action): ").font(.callout.weight(.semibold))
                            Text(result.detail).font(.callout).foregroundColor(.secondary)
                        }
                    }
                }

                sectionTitle("Startup / Login Items")
                Text("User items can be disabled instantly (unloaded + plist moved aside, re-enable any time). System items need admin rights and are listed for review.")
                    .foregroundColor(.secondary)
                VStack(alignment: .leading, spacing: 8) {
                    ForEach(model.startupItems.prefix(60)) { item in
                        HStack(spacing: 10) {
                            Circle().fill(item.isLoaded ? Color.green : Color.secondary.opacity(0.4)).frame(width: 8, height: 8)
                            VStack(alignment: .leading, spacing: 1) {
                                Text(item.label).lineLimit(1)
                                Text("\(item.scope) · \(item.program ?? item.plistPath)").font(.caption).foregroundColor(.secondary).lineLimit(1)
                            }
                            Spacer()
                            Text(item.isLoaded ? "Loaded" : "Not loaded")
                                .font(.caption.weight(.semibold))
                                .foregroundColor(item.isLoaded ? .green : .secondary)
                                .padding(.horizontal, 8).padding(.vertical, 3)
                                .background(Capsule().fill((item.isLoaded ? Color.green : Color.secondary).opacity(0.13)))
                            if item.scope == "User" {
                                smallAction(item.isLoaded ? "Disable" : "Disable", tint: .red) { model.disableStartupItem(item) }
                            }
                            smallAction("Finder") { model.revealInFinder(item.plistPath) }
                        }
                        .padding(10)
                        .background(cardBackground())
                    }
                    if model.startupItems.isEmpty {
                        Text("No startup items loaded yet — click Load Startup Items.").foregroundColor(.secondary)
                    }
                }
                if !model.disabledStartupLabels.isEmpty {
                    sectionTitle("Disabled Items")
                    VStack(alignment: .leading, spacing: 8) {
                        ForEach(model.disabledStartupLabels, id: \.self) { label in
                            HStack(spacing: 10) {
                                Image(systemName: "power").foregroundColor(.secondary)
                                Text(label)
                                Spacer()
                                smallAction("Enable") { model.enableStartupItem(label: label) }
                            }
                            .padding(10)
                            .background(cardBackground())
                        }
                    }
                }
                Spacer(minLength: 8)
            }
            .padding(6)
        }
    }

    private func maintenanceCard(_ title: String, icon: String, tint: Color, detail: String, featureID: String, action: @escaping () -> Void) -> some View {
        let busy = model.isBusy(featureID)
        return VStack(alignment: .leading, spacing: 8) {
            Image(systemName: icon).font(.system(size: 15, weight: .semibold)).foregroundColor(tint)
                .frame(width: 30, height: 30).background(tint.opacity(0.14)).cornerRadius(8)
            Text(title).font(.headline)
            Text(detail).font(.caption).foregroundColor(.secondary)
            HStack(spacing: 6) {
                if busy { ProgressView().controlSize(.small) }
                smallAction(busy ? "Running…" : "Run", tint: tint) { action() }
                    .disabled(busy)
            }
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(cardBackground())
        .shadow(color: .black.opacity(0.06), radius: 8, x: 0, y: 2)
    }

    // MARK: - Applications (15)

    private func applicationsTab() -> some View {
        VStack(alignment: .leading, spacing: 14) {
            tabHeader("Applications", "Uninstall apps with their leftover support files, reset misbehaving apps, and check for updates via each app's Sparkle feed.")
            HStack(spacing: 10) {
                primaryButton("Load Apps", icon: "square.grid.2x2", featureID: "apps") { model.loadInstalledApps() }
                primaryButton("Check for Updates", icon: "arrow.down.circle", featureID: "updates") { model.checkForAppUpdates() }
                TextField("Search apps…", text: Binding(get: { model.appSearchText }, set: { model.appSearchText = $0 }))
                    .frame(width: 220)
                if !model.installedApps.isEmpty {
                    Text("\(filteredApps.count) of \(model.installedApps.count) apps").foregroundColor(.secondary)
                }
            }
            if !model.appUpdates.isEmpty {
                sectionTitle("Updates Available (\(model.appUpdates.count))")
                VStack(alignment: .leading, spacing: 8) {
                    ForEach(model.appUpdates) { update in
                        HStack(spacing: 10) {
                            Image(systemName: "arrow.down.circle.fill").foregroundColor(.green)
                            VStack(alignment: .leading, spacing: 1) {
                                Text("\(update.name): \(update.currentVersion ?? "?") → \(update.latestVersion ?? "?")").font(.callout)
                                Text(update.feedURL).font(.caption2).foregroundColor(.secondary).lineLimit(1)
                            }
                            Spacer()
                            smallAction("Reveal") { model.revealInFinder(update.path) }
                        }
                        .padding(10)
                        .background(cardBackground())
                    }
                }
            }
            List {
                ForEach(filteredApps.prefix(250)) { app in
                    HStack(spacing: 10) {
                        Image(systemName: "app.badge").foregroundColor(.blue)
                        VStack(alignment: .leading, spacing: 1) {
                            Text(app.name).lineLimit(1)
                            Text("\(app.version.map { "v\($0) · " } ?? "")\(app.bundleID ?? "") · \(app.path)")
                                .font(.caption).foregroundColor(.secondary).lineLimit(1)
                        }
                        Spacer()
                        Text(app.sizeText).monospacedDigit().foregroundColor(.secondary)
                        smallAction("Reset") { model.resetApp(app) }
                        smallAction("Finder") { model.revealInFinder(app.path) }
                        smallAction("Uninstall", tint: .red) { model.uninstallApp(app) }
                    }
                }
            }
            .frame(minHeight: 200)
            Text("Uninstall and Reset move files to the Trash (you can restore them from Trash) and remove leftover caches/preferences/containers for the app's bundle ID.")
                .font(.caption).foregroundColor(.secondary)
        }
        .padding(6)
    }

    private var filteredApps: [InstalledApp] {
        let query = model.appSearchText.trimmingCharacters(in: .whitespaces).lowercased()
        guard !query.isEmpty else { return model.installedApps }
        return model.installedApps.filter {
            $0.name.lowercased().contains(query)
                || ($0.bundleID?.lowercased().contains(query) ?? false)
        }
    }

    // MARK: - Space Lens (16)

    private func spaceLensTab() -> some View {
        VStack(alignment: .leading, spacing: 14) {
            tabHeader("Space Lens", "A visual map of what is heavy on this drive. Click a folder block or row to drill in.")
            HStack(spacing: 10) {
                TextField("/Users/you", text: Binding(get: { model.spaceRootPath }, set: { model.spaceRootPath = $0 }))
                    .frame(width: 420)
                primaryButton("Map", icon: "map", featureID: "space") { model.loadSpaceLens() }
                smallAction("Up") { model.goUpSpace() }
                smallAction("Finder") { model.revealInFinder(model.spaceRootPath) }
                if !model.spaceNodes.isEmpty {
                    let total = model.spaceNodes.reduce(Int64(0)) { $0 + $1.sizeBytes }
                    Text("\(model.spaceNodes.count) items · \(FileSizeHelper.formatted(total))").foregroundColor(.secondary)
                }
            }
            GeometryReader { geo in
                ZStack(alignment: .topLeading) {
                    RoundedRectangle(cornerRadius: 12).fill(Color.secondary.opacity(0.08))
                    ForEach(Array(SpaceLensService.layout(nodes: model.spaceNodes, in: geo.frame(in: .local)).enumerated()), id: \.offset) { pair in
                        let idx = pair.offset
                        let entry = pair.element
                        let palette: [Color] = [.blue, .teal, .green, .orange, .purple, .pink, .yellow, .red, .indigo, .mint]
                        Rectangle()
                            .fill(palette[idx % palette.count].opacity(0.75))
                            .frame(width: max(entry.frame.width - 2, 0), height: max(entry.frame.height - 2, 0))
                            .offset(x: entry.frame.minX + 1, y: entry.frame.minY + 1)
                            .overlay {
                                if entry.frame.width > 90, entry.frame.height > 34 {
                                    VStack(alignment: .leading, spacing: 1) {
                                        Text(entry.node.name).font(.caption.weight(.semibold)).foregroundColor(.white).lineLimit(1)
                                        Text(entry.node.sizeText).font(.caption2).foregroundColor(.white.opacity(0.85))
                                    }
                                    .frame(width: entry.frame.width - 10, height: entry.frame.height - 8, alignment: .topLeading)
                                }
                            }
                            .onTapGesture { model.drillIntoSpace(entry.node) }
                    }
                }
            }
            .frame(height: 300)
            List {
                ForEach(model.spaceNodes) { node in
                    HStack(spacing: 10) {
                        Image(systemName: node.isDirectory ? "folder.fill" : "doc").foregroundColor(node.isDirectory ? .blue : .secondary)
                        Text(node.name).lineLimit(1)
                        Spacer()
                        Text(node.sizeText).monospacedDigit().foregroundColor(.secondary)
                        if node.isDirectory {
                            smallAction("Open") { model.drillIntoSpace(node) }
                        }
                        smallAction("Finder") { model.revealInFinder(node.path) }
                    }
                }
            }
            .frame(minHeight: 160)
        }
        .padding(6)
    }

    // MARK: - Cloud Cleanup (17)

    private func cloudTab() -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                tabHeader("Cloud Cleanup", "Review local copies synced by iCloud Drive, Google Drive, OneDrive and Dropbox in one place. Clearing moves files to Trash; the cloud originals stay synced unless you delete them in the service's app.")
                HStack(spacing: 10) {
                    primaryButton("Scan Cloud Folders", icon: "icloud", featureID: "cloud") { model.scanCloud() }
                    if !model.cloudItems.isEmpty {
                        smallAction("Clear All Listed", tint: .red) { model.clearCloudItems(model.cloudItems) }
                    }
                }
                LazyVGrid(columns: [
                    GridItem(.flexible(), spacing: 12),
                    GridItem(.flexible(), spacing: 12),
                ], spacing: 12) {
                    ForEach(model.cloudFolders) { folder in
                        VStack(alignment: .leading, spacing: 6) {
                            HStack(spacing: 8) {
                                Image(systemName: "icloud.fill").foregroundColor(.blue)
                                Text(folder.service).font(.headline)
                                Spacer()
                                Text(folder.sizeText).font(.callout.weight(.semibold)).monospacedDigit()
                            }
                            Text(folder.path).font(.caption).foregroundColor(.secondary).lineLimit(1)
                            Text("\(folder.fileCount) files").font(.caption).foregroundColor(.secondary)
                            smallAction("Finder") { model.revealInFinder(folder.path) }
                        }
                        .padding(14)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(cardBackground())
                        .shadow(color: .black.opacity(0.05), radius: 8, x: 0, y: 2)
                    }
                }
                if model.cloudFolders.isEmpty {
                    Text("No cloud folders detected yet — click Scan Cloud Folders.").foregroundColor(.secondary)
                }
                sectionTitle("Largest Cloud Files")
                VStack(alignment: .leading, spacing: 8) {
                    ForEach(model.cloudItems) { item in
                        HStack(spacing: 10) {
                            Image(systemName: "doc.fill").foregroundColor(.secondary)
                            VStack(alignment: .leading, spacing: 1) {
                                Text((item.path as NSString).lastPathComponent).lineLimit(1)
                                Text("\(item.service) · \(item.path)").font(.caption).foregroundColor(.secondary).lineLimit(1)
                            }
                            Spacer()
                            Text(item.sizeText).monospacedDigit()
                            smallAction("Finder") { model.revealInFinder(item.path) }
                            smallAction("Clear", tint: .red) { model.clearCloudItems([item]) }
                        }
                        .padding(10)
                        .background(cardBackground())
                    }
                }
                Spacer(minLength: 8)
            }
            .padding(6)
        }
    }

    // MARK: - Monitor / menu-bar stats (18)

    private func monitorTab() -> some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(alignment: .firstTextBaseline) {
                tabHeader("Monitor", "Live CPU load, memory pressure, battery, storage and the apps troubling your Mac right now.")
                Spacer()
                primaryButton("Refresh", icon: "arrow.clockwise", featureID: "snapshot") { model.refreshSystemSnapshot() }
            }
            if let snap = model.systemSnapshot {
                LazyVGrid(columns: [
                    GridItem(.flexible(), spacing: 12),
                    GridItem(.flexible(), spacing: 12),
                ], spacing: 12) {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("CPU load").font(.headline)
                        Text("\(Int(snap.cpuPercent))%").font(.system(size: 28, weight: .bold))
                        progressBar(fraction: snap.cpuPercent / 100, tint: snap.cpuPercent > 80 ? .red : .blue)
                        Text("1-minute load average ÷ cores").font(.caption).foregroundColor(.secondary)
                    }
                    .padding(16).frame(maxWidth: .infinity, alignment: .leading)
                    .background(cardBackground()).shadow(color: .black.opacity(0.05), radius: 8, x: 0, y: 2)

                    VStack(alignment: .leading, spacing: 8) {
                        HStack {
                            Text("Memory").font(.headline)
                            Spacer()
                            Text(snap.memoryPressure)
                                .font(.caption.weight(.semibold))
                                .foregroundColor(.white)
                                .padding(.horizontal, 8).padding(.vertical, 3)
                                .background(Capsule().fill(memoryTint(snap.memoryPressure)))
                        }
                        Text("\(Int(snap.memoryPercent))%").font(.system(size: 28, weight: .bold))
                        progressBar(fraction: snap.memoryPercent / 100, tint: snap.memoryPercent > 85 ? .red : .teal)
                        Text("\(FileSizeHelper.formatted(snap.usedMemoryBytes)) of \(FileSizeHelper.formatted(snap.totalMemoryBytes)) used")
                            .font(.caption).foregroundColor(.secondary)
                    }
                    .padding(16).frame(maxWidth: .infinity, alignment: .leading)
                    .background(cardBackground()).shadow(color: .black.opacity(0.05), radius: 8, x: 0, y: 2)

                    VStack(alignment: .leading, spacing: 8) {
                        Text("Storage").font(.headline)
                        let used = max(snap.totalDiskBytes - snap.freeDiskBytes, 0)
                        Text(FileSizeHelper.formatted(snap.freeDiskBytes) + " free").font(.system(size: 22, weight: .bold))
                        progressBar(fraction: snap.totalDiskBytes > 0 ? Double(used) / Double(snap.totalDiskBytes) : 0, tint: .green)
                        Text("\(FileSizeHelper.formatted(used)) of \(FileSizeHelper.formatted(snap.totalDiskBytes)) used")
                            .font(.caption).foregroundColor(.secondary)
                    }
                    .padding(16).frame(maxWidth: .infinity, alignment: .leading)
                    .background(cardBackground()).shadow(color: .black.opacity(0.05), radius: 8, x: 0, y: 2)

                    VStack(alignment: .leading, spacing: 8) {
                        Text("Battery").font(.headline)
                        if let pct = snap.batteryPercent {
                            HStack(spacing: 8) {
                                Image(systemName: snap.batteryCharging == true ? "battery.100percent.bolt" : "battery.75percent")
                                    .font(.system(size: 20)).foregroundColor(.green)
                                Text("\(pct)%").font(.system(size: 28, weight: .bold))
                                Text(snap.batteryCharging == true ? "Charging" : "On battery").foregroundColor(.secondary)
                            }
                            progressBar(fraction: Double(pct) / 100, tint: pct < 20 ? .red : .green)
                        } else {
                            Text("Desktop Mac — no battery").foregroundColor(.secondary)
                            Text("This snapshot is also available any time from the MacGuard Pro menu-bar icon.").font(.caption).foregroundColor(.secondary)
                        }
                    }
                    .padding(16).frame(maxWidth: .infinity, alignment: .leading)
                    .background(cardBackground()).shadow(color: .black.opacity(0.05), radius: 8, x: 0, y: 2)
                }

                sectionTitle("Troublesome Apps (top CPU)")
                VStack(alignment: .leading, spacing: 8) {
                    ForEach(snap.topProcesses) { process in
                        HStack(spacing: 10) {
                            Image(systemName: "cpu").foregroundColor(.orange)
                            Text(process.name).lineLimit(1)
                            Text("PID \(process.pid)").font(.caption).foregroundColor(.secondary)
                            Spacer()
                            Text(String(format: "%.1f%%", process.cpuPercent)).monospacedDigit()
                            Text(FileSizeHelper.formatted(process.memoryBytes)).monospacedDigit().foregroundColor(.secondary)
                        }
                        .padding(10)
                        .background(cardBackground())
                    }
                }
            } else {
                Text("No snapshot yet — click Refresh.").foregroundColor(.secondary)
            }
            Spacer(minLength: 4)
        }
        .padding(6)
        .onAppear { if model.systemSnapshot == nil { model.refreshSystemSnapshot() } }
    }

    private func memoryTint(_ pressure: String) -> Color {
        switch pressure {
        case "Normal": return .green
        case "Warn": return .orange
        case "Critical": return .red
        default: return .secondary
        }
    }

    private var statusBar: some View {
        VStack(spacing: 6) {
        Divider()
        HStack {
            Text(model.statusText)
                .font(.caption)
                .foregroundColor(.secondary)
            Spacer()
            Text("\(model.findings.count) findings · \(model.quarantineRecords.count) quarantined")
                .font(.caption)
                .foregroundColor(.secondary)
        }
        }
    }
    
    private func color(for severity: ThreatSeverity) -> Color {
        switch severity {
        case .critical: return .red
        case .high: return .orange
        case .medium: return .yellow
        case .low: return .blue
        case .info: return .gray
        }
    }
    
    private func dateText(_ date: Date) -> String {
        DateFormatter.localizedString(from: date, dateStyle: .medium, timeStyle: .short)
    }
}
