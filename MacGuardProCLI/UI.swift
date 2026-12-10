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
            "Version: 1.0.0 (dev build)",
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
}

// MARK: - Views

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
        VStack(alignment: .leading, spacing: 8) {
            Text("MacGuard Pro")
                .font(.largeTitle)
                .bold()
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
                    if model.isScanning {
                        ProgressView().controlSize(.small)
                    }
                    Text(model.isScanning ? "Scanning…" : "Run Scan")
                }
                .disabled(model.isScanning)
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.return, modifiers: [.command, .shift])
                Button("Export Reports") { model.exportReports() }
                .keyboardShortcut("e", modifiers: .command)
                Button("Reload") { model.reload() }
                .keyboardShortcut("r", modifiers: .command)
            }
        }
    }
    
    private func findingsTab() -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text("Findings (\(model.filteredFindings.count) of \(model.findings.count))")
                    .bold()
                Spacer()
                Button { model.cleanThreats() } label: {
                    Label("Clean Threats (\(model.cleanableCount))", systemImage: "trash")
                }
                .buttonStyle(.borderedProminent)
                .tint(.red)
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
        VStack(alignment: .leading, spacing: 16) {
                HStack(alignment: .firstTextBaseline) {
                    Text("Overview")
                        .font(.system(size: 26, weight: .semibold))
                    Spacer()
                    if let session = model.sessions.first {
                        Text("Last scan \(dateText(session.startDate))")
                            .font(.caption)
                            .foregroundColor(.secondary)
                    }
                }
                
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
    
    private func statCard(_ label: String, value: String, icon: String, tint: Color) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Image(systemName: icon)
                .font(.system(size: 14, weight: .semibold))
                .foregroundColor(tint)
                .frame(width: 30, height: 30)
                .background(tint.opacity(0.14))
                .cornerRadius(8)
            Text(value)
                .font(.system(size: 30, weight: .bold))
                .lineLimit(1)
                .minimumScaleFactor(0.6)
            Text(label)
                .font(.subheadline)
                .foregroundColor(.secondary)
                .lineLimit(1)
                .minimumScaleFactor(0.7)
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(cardBackground())
        .shadow(color: .black.opacity(0.05), radius: 8, x: 0, y: 2)
    }
    
    private func severityCard() -> some View {
        let maxCount = max(model.severityCounts.values.max() ?? 0, 1)
        return VStack(alignment: .leading, spacing: 10) {
            Text("Findings by severity").font(.headline)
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
                            .frame(width: 64, alignment: .leading)
                        ZStack(alignment: .leading) {
                            RoundedRectangle(cornerRadius: 3, style: .continuous)
                                .fill(Color.secondary.opacity(0.15))
                                .frame(width: 130, height: 7)
                            RoundedRectangle(cornerRadius: 3, style: .continuous)
                                .fill(color(for: severity))
                                .frame(width: 130 * CGFloat(count) / CGFloat(maxCount), height: 7)
                        }
                        Text("\(count)")
                            .font(.system(.body, design: .monospaced))
                            .foregroundColor(.secondary)
                        Spacer()
                    }
                }
            }
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(cardBackground())
        .shadow(color: .black.opacity(0.05), radius: 8, x: 0, y: 2)
    }
    
    private func scannerCard() -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Top scanners").font(.headline)
            if model.scannerCounts.isEmpty {
                Text("No scanner results yet.")
                    .foregroundColor(.secondary)
            } else {
                ForEach(model.scannerCounts.prefix(8)) { entry in
                    HStack(spacing: 10) {
                        Text(entry.name)
                            .lineLimit(1)
                        Spacer()
                        Text("\(entry.count)")
                            .font(.system(.body, design: .monospaced))
                            .foregroundColor(.secondary)
                    }
                }
            }
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(cardBackground())
        .shadow(color: .black.opacity(0.05), radius: 8, x: 0, y: 2)
    }
    
    private func latestSessionCard(_ session: ScanSession) -> some View {
        HStack(spacing: 12) {
            Image(systemName: "clock.arrow.circlepath")
                .font(.system(size: 15, weight: .semibold))
                .foregroundColor(.secondary)
                .frame(width: 34, height: 34)
                .background(Color.secondary.opacity(0.12))
                .cornerRadius(9)
            VStack(alignment: .leading, spacing: 2) {
                Text("Latest session").font(.headline)
                Text("\(String(session.sessionId.uuidString.prefix(8)).uppercased()) · \(dateText(session.startDate))")
                    .font(.subheadline)
                    .foregroundColor(.secondary)
            }
            Spacer()
            VStack(alignment: .trailing, spacing: 2) {
                Text("\(session.findingsCount) findings").font(.subheadline).bold()
                Text(session.status.rawValue).font(.caption).foregroundColor(.secondary)
            }
        }
        .padding(16)
        .frame(maxWidth: .infinity)
        .background(cardBackground())
        .shadow(color: .black.opacity(0.05), radius: 8, x: 0, y: 2)
    }
    
    private func cardBackground() -> some View {
        RoundedRectangle(cornerRadius: 14, style: .continuous)
            .fill(Color(nsColor: .controlBackgroundColor))
            .overlay(
                RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .stroke(Color(nsColor: .separatorColor).opacity(0.45), lineWidth: 1)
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
                Text("Version 1.0.0 (dev build)")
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
    
    private var statusBar: some View {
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
