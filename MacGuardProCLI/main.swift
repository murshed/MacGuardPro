import Foundation
import MacGuardPro

enum CLIError: Error {
    case unknownCommand(String)
    case invalidArgument(String)
}

@main
struct MacGuardProCLI {
    static func main() async {
        let args = CommandLine.arguments
        let command = args.count > 1 ? args[1] : "scan"
        let rest = args.count > 2 ? Array(args.dropFirst(2)) : []

        do {
        switch command {
        case "scan":
            try await runScan(rest)
        case "export":
            try runExport(rest)
        case "permissions":
            runPermissions()
        case "history":
            runHistory()
        case "allowlist":
            try runAllowlist(rest)
        case "quarantine":
            try runQuarantine(rest)
        case "watch":
            try await runWatch(rest)
        case "install-schedule":
            try runInstallSchedule()
        case "signatures":
            try await runSignatures(rest)
        case "settings":
            try runSettings(rest)
        case "schedule":
            try await runSchedule(rest)
        case "ui":
            MacGuardUI.run()
        case "help", "-h", "--help":
            printUsage()
        default:
            throw CLIError.unknownCommand(command)
        }
        } catch let error as CLIError {
            switch error {
            case .unknownCommand(let cmd):
                FileHandle.standardError.write(Data("Unknown command: \(cmd)\n".utf8))
                printUsage()
            case .invalidArgument(let message):
                FileHandle.standardError.write(Data("Error: \(message)\n".utf8))
            }
            exit(1)
        } catch {
            FileHandle.standardError.write(Data("Error: \(error)\n".utf8))
            exit(1)
        }
    }

    // MARK: - Shared

    static func defaultScanners() -> [SecurityScanner] {
        [
            ProcessInspector(), FileScanner(), StartupInspector(), CodeSigningVerifier(),
            CredentialScanner(), NodeScanner(), PhpScanner(), WordPressScanner(),
            DockerScanner(), NetworkMonitor(), SecurityAuditor(),
        ]
    }

    /// Scanner subsets per mode. Quick/full/scheduled run everything;
    /// developer/wordpress focus on relevant scanners; custom scans only
    /// the given path with FileScanner.
    static func scanners(for mode: ScanMode) -> [SecurityScanner] {
        switch mode {
        case .quick, .full, .scheduled, .deep:
            return defaultScanners()
        case .developer:
            return [ProcessInspector(), FileScanner(), CredentialScanner(), NodeScanner(), PhpScanner(), WordPressScanner(), StartupInspector()]
        case .wordpress:
            return [WordPressScanner(), FileScanner(), CredentialScanner(), StartupInspector()]
        case .custom:
            return [FileScanner()]
        }
    }

    static func printUsage() {
        print("""
        MacGuard Pro CLI
        Usage: MacGuardProCLI [command]
          scan [mode] [path]        Run a scan (quick|full|deep|developer|wordpress|custom|scheduled), persist, write reports (default: quick)
          ui                        Launch the SwiftUI interface (Findings/History/Quarantine/Allowlist)
          export [format]           Export persisted findings (json|csv|pdf; default: all three)
          history                   List past scan sessions
          permissions               Show Full Disk Access heuristic + scan-path readability
          allowlist                 List allowlist entries
          allowlist add <path> [reason...]
          allowlist remove <uuid>
          allowlist check <path>
          allowlist add-hash <sha256> [reason...]
          allowlist check-hash <sha256>
          quarantine                List quarantined files
          quarantine add <path> [reason...]
          quarantine restore <uuid>
          quarantine delete <uuid>
          quarantine findings [severity] [apply]
                                    Quarantine files from persisted findings recommending quarantine (dry-run unless apply)
          watch [seconds]           Watch /tmp + ~/Library/LaunchAgents for file changes (FSEvents)
          schedule <seconds> [mode] [path]
                                    Run scans on a timer in-process (Ctrl-C to stop)
          install-schedule          Write a LaunchAgent plist for a daily 02:00 scan
          signatures [dir]        Load threat-intel signatures and match against persisted findings
          signatures update <url> Download signature feed JSON into Application Support (merged with bundled)
          settings [list|get|set|delete] Manage key-value settings; scan.excludePaths (comma-separated) is honored by scans
          help                      Show this help
        """)
    }

    static func writeReports(_ records: [ScanFindingRecord], formats: [ExportFormat] = [.json, .csv, .pdf]) throws {
        let cwd = URL(filePath: FileManager.default.currentDirectoryPath)
        for format in formats {
            let ext: String
            switch format {
            case .json: ext = "json"
            case .csv: ext = "csv"
            case .pdf: ext = "pdf"
            }
            let url = cwd.appendingPathComponent("macguard-report.\(ext)")
            do {
                try ReportExporter.export(records, format: format).write(to: url)
                print("Wrote \(url.path)")
            } catch {
                if format == .pdf {
                    FileHandle.standardError.write(Data("Warning: PDF export failed: \(error)\n".utf8))
                } else {
                    throw error
                }
            }
        }
    }

    // MARK: - Commands

    static func runScan(_ args: [String]) async throws {
        let mode: ScanMode
        if let name = args.first {
            guard let parsed = ScanMode(rawValue: name) else {
                throw CLIError.invalidArgument("unknown scan mode '\(name)' (try: quick, full, developer, wordpress, custom, scheduled)")
            }
            mode = parsed
        } else {
            mode = .quick
        }
        let customPath = args.count > 1 ? args[1] : nil
        if mode == .custom && customPath == nil {
            throw CLIError.invalidArgument("usage: scan custom <path>")
        }
        let entries = PersistenceManager.shared.loadAllowlist()
        let allowlistedPaths = Set(entries.map(\.path).filter { !$0.isEmpty })
        let allowlistedHashes = Set(entries.compactMap(\.sha256))
        let excludedSetting = PersistenceManager.shared.getSetting(key: "scan.excludePaths") ?? ""
        let excludedPaths = Set(excludedSetting.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty })
        let context = ScanContext(mode: mode, excludedPaths: excludedPaths, allowlistedPaths: allowlistedPaths, allowlistedHashes: allowlistedHashes, customPath: customPath)
        print("MacGuard Pro \u{2014} macOS Security Scanner")
        let pathSuffix = customPath.map { " (" + $0 + ")" } ?? ""
        print("Running " + mode.displayName + " with built-in scanners..." + pathSuffix)

        let coordinator = ScanCoordinator(scanners: scanners(for: mode))
        let (session, findings) = try await coordinator.scan(context: context)
        let allowlistedCount = findings.filter(\.isAllowlisted).count

        print("Scan complete: \(findings.count) finding(s) (\(allowlistedCount) allowlisted) in session \(session.sessionId.uuidString)")
        for f in findings.prefix(20) {
            print("  [\(f.severity.rawValue)] \(f.title) \u{2014} \(f.detail)")
        }
        if findings.count > 20 {
            print("  ... and \(findings.count - 20) more")
        }

        let records = findings.map { ScanFindingRecord(from: $0) }
        PersistenceManager.shared.addSession(session)
        PersistenceManager.shared.saveFindings(records)
        print("Persisted to Application Support/MacGuardPro/")

        try writeReports(records)
    }

    static func runExport(_ args: [String]) throws {
        var formats: [ExportFormat] = [.json, .csv, .pdf]
        if let name = args.first {
            switch name.lowercased() {
            case "json": formats = [.json]
            case "csv": formats = [.csv]
            case "pdf": formats = [.pdf]
            default:
                throw CLIError.invalidArgument("unknown export format '\(name)' (try: json, csv, pdf)")
            }
        }
        let records = PersistenceManager.shared.loadFindings()
        print("Exporting \(records.count) persisted finding(s)...")
        try writeReports(records, formats: formats)
    }

    static func runPermissions() {
        let pm = PermissionManager.shared
        print("Full Disk Access (heuristic): \(pm.hasFullDiskAccess ? "likely granted" : "NOT granted")")
        if !pm.hasFullDiskAccess {
            print("Grant in System Settings > Privacy & Security > Full Disk Access, then restart the CLI.")
        }
        print("Path readability:")
        for status in pm.pathStatuses() {
            print("  \(status.readable ? "OK " : "NO ") \(status.path)")
        }
    }

    static func runHistory() {
        let sessions = PersistenceManager.shared.loadSessions().sorted { $0.startDate > $1.startDate }
        if sessions.isEmpty {
            print("No scan sessions recorded yet. Run `MacGuardProCLI scan` first.")
            return
        }
        for s in sessions {
            let when = DateFormatter.localizedString(from: s.startDate, dateStyle: .medium, timeStyle: .short)
            print("\(s.sessionId.uuidString)  \(when)  findings=\(s.findingsCount)  status=\(s.status.rawValue)")
        }
    }

    static func runAllowlist(_ args: [String]) throws {
        let pm = PersistenceManager.shared
        let sub = args.first ?? "list"
        switch sub {
        case "list":
            let entries = pm.loadAllowlist()
            if entries.isEmpty { print("Allowlist is empty."); return }
            for e in entries {
                let label = e.path.isEmpty ? "sha256:" + (e.sha256 ?? "?") : e.path
                print("\(e.id.uuidString)  \(label)  \(e.reason.isEmpty ? "" : "(\(e.reason))")")
            }
        case "add":
            guard args.count >= 2 else { throw CLIError.invalidArgument("usage: allowlist add <path> [reason...]") }
            let path = args[1]
            let reason = args.count > 2 ? args[2...].joined(separator: " ") : ""
            let entry = AllowlistEntry(path: path, reason: reason)
            pm.addToAllowlist(entry)
            print("Allowlisted \(path) (\(entry.id.uuidString))")
        case "remove":
            guard args.count >= 2, let id = UUID(uuidString: args[1]) else {
                throw CLIError.invalidArgument("usage: allowlist remove <uuid>")
            }
            pm.removeFromAllowlist(id: id)
            print("Removed \(id.uuidString) from allowlist")
        case "check":
            guard args.count >= 2 else { throw CLIError.invalidArgument("usage: allowlist check <path>") }
            print(pm.isAllowlisted(path: args[1]) ? "\(args[1]) is allowlisted" : "\(args[1]) is NOT allowlisted")
        case "add-hash":
            guard args.count >= 2 else { throw CLIError.invalidArgument("usage: allowlist add-hash <sha256> [reason...]") }
            let hash = args[1].lowercased()
            guard hash.count == 64, hash.allSatisfy({ $0.isHexDigit }) else {
                throw CLIError.invalidArgument("not a SHA-256 hash (64 hex chars): \(args[1])")
            }
            let reason = args.count > 2 ? args[2...].joined(separator: " ") : ""
            let entry = AllowlistEntry(path: "", reason: reason, sha256: hash)
            pm.addToAllowlist(entry)
            print("Allowlisted hash \(hash) (\(entry.id.uuidString))")
        case "check-hash":
            guard args.count >= 2 else { throw CLIError.invalidArgument("usage: allowlist check-hash <sha256>") }
            print(pm.isAllowlistedHash(args[1]) ? "\(args[1]) is allowlisted" : "\(args[1]) is NOT allowlisted")
        default:
            throw CLIError.unknownCommand("allowlist \(sub)")
        }
    }

    static func runQuarantine(_ args: [String]) throws {
        let pm = PersistenceManager.shared
        let sub = args.first ?? "list"
        switch sub {
        case "list":
            let records = pm.loadQuarantine()
            if records.isEmpty { print("Quarantine is empty."); return }
            for r in records {
                let sha = r.sha256.map { String($0.prefix(12)) + "\u{2026}" } ?? "no-hash"
                print("\(r.id.uuidString)  \(r.originalPath ?? "?")  [\(sha)]  \(r.detectionReason)  status=\(r.status.rawValue)")
            }
        case "add":
            guard args.count >= 2 else { throw CLIError.invalidArgument("usage: quarantine add <path> [reason...]") }
            let path = args[1]
            let reason = args.count > 2 ? args[2...].joined(separator: " ") : "Quarantined via CLI"
            if pm.quarantineFile(at: path, reason: reason) {
                print("Quarantined \(path)")
            } else {
                throw CLIError.invalidArgument("failed to quarantine \(path) (missing file or destination exists)")
            }
        case "restore":
            guard args.count >= 2, let id = UUID(uuidString: args[1]) else {
                throw CLIError.invalidArgument("usage: quarantine restore <uuid>")
            }
            print(pm.restoreQuarantine(id: id) ? "Restored \(id.uuidString)" : "Restore failed for \(id.uuidString)")
        case "delete":
            guard args.count >= 2, let id = UUID(uuidString: args[1]) else {
                throw CLIError.invalidArgument("usage: quarantine delete <uuid>")
            }
            print(pm.deleteQuarantineItem(id: id) ? "Deleted \(id.uuidString)" : "Delete failed for \(id.uuidString)")
        case "findings":
            var minSeverity: ThreatSeverity?
            var apply = false
            for token in args.dropFirst() {
                let t = token.lowercased()
                if t == "apply" {
                    apply = true
                } else if let sev = ThreatSeverity(rawValue: t) {
                    minSeverity = sev
                } else {
                    throw CLIError.invalidArgument("usage: quarantine findings [info|low|medium|high|critical] [apply]")
                }
            }
            // Candidates: scanner recommended quarantine, not allowlisted,
            // file still present, severity at or above the threshold (if given).
            // sortOrder is inverted (critical=0), so >= severity means <= sortOrder.
            let candidates = pm.loadFindings().filter { f in
                guard f.recommendedAction == .quarantine, !f.isAllowlisted,
                      let path = f.filePath, FileManager.default.fileExists(atPath: path) else { return false }
                if let min = minSeverity { return f.severity.sortOrder <= min.sortOrder }
                return true
            }
            let sevLabel = minSeverity.map { ">=" + $0.rawValue } ?? "any"
            if candidates.isEmpty {
                print("No quarantinable findings (recommendedAction=quarantine, severity \(sevLabel)).")
                return
            }
            if !apply {
                print("Dry run: \(candidates.count) candidate(s) (severity \(sevLabel)). Re-run with 'apply' to quarantine:")
                for f in candidates {
                    print("  [\(f.severity.rawValue)] \(f.title) \u{2014} \(f.filePath ?? "?")")
                }
                return
            }
            var succeeded = 0
            for f in candidates {
                let path = f.filePath!
                if pm.quarantineFile(at: path, reason: "finding: \(f.title) [\(f.severity.rawValue)]") {
                    print("Quarantined \(path)")
                    succeeded += 1
                } else {
                    print("FAILED \(path)")
                }
            }
            print("\(succeeded)/\(candidates.count) file(s) quarantined.")

        default:
            throw CLIError.unknownCommand("quarantine \(sub)")
        }
    }

    static func runWatch(_ args: [String]) async throws {
        let seconds = args.first.flatMap { Int($0) } ?? 10
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        let paths = ["/tmp", home + "/Library/LaunchAgents"]
        let monitor = FSEventsMonitor()
        monitor.onEvent = { changed in
            for p in changed { print("change: \(p)") }
        }
        guard monitor.start(paths: paths) else {
            throw CLIError.invalidArgument("failed to start FSEvents stream")
        }
        print("Watching \(paths.joined(separator: ", ")) for \(seconds)s \u{2014} make some file changes...")
        try await Task.sleep(nanoseconds: UInt64(max(seconds, 1)) * 1_000_000_000)
        monitor.stop()
        print("Watch complete.")
    }

    static func runSignatures(_ args: [String]) async throws {
        let fm = FileManager.default
        let home = fm.homeDirectoryForCurrentUser.path
        
        // `signatures update <url>`: download a signature feed into the
        // Application Support signatures directory; plain `signatures`
        // runs merge it with the bundled set (duplicates skipped by id).
        if args.first == "update" {
            guard args.count > 1, let url = URL(string: args[1]),
                  let scheme = url.scheme?.lowercased(),
                  ["http", "https"].contains(scheme) else {
                throw CLIError.invalidArgument("usage: signatures update <http(s)://url-to-signatures.json>")
            }
            let data: Data
            let status: Int
            do {
                let (downloaded, response) = try await URLSession.shared.data(from: url)
                data = downloaded
                status = (response as? HTTPURLResponse)?.statusCode ?? -1
            } catch {
                throw CLIError.invalidArgument("download failed from \(url): \(error.localizedDescription)")
            }
            guard (200..<300).contains(status) else {
                throw CLIError.invalidArgument("download failed: HTTP \(status) from \(url)")
            }
            let decoder = JSONDecoder()
            decoder.dateDecodingStrategy = .iso8601
            let decodedCount: Int
            if let decoded = try? decoder.decode([Signature].self, from: data) {
                decodedCount = decoded.count
            } else if (try? decoder.decode(Signature.self, from: data)) != nil {
                decodedCount = 1
            } else {
                throw CLIError.invalidArgument("downloaded data from \(url) is not valid signature JSON (expected a Signature or [Signature])")
            }
            let dirPath = home + "/Library/Application Support/MacGuardPro/Signatures"
            try fm.createDirectory(atPath: dirPath, withIntermediateDirectories: true)
            let destPath = dirPath + "/remote-signatures.json"
            try data.write(to: URL(filePath: destPath), options: .atomic)
            print("Saved \(decodedCount) signature(s) from \(url) to \(destPath)")
            print("Run `MacGuardProCLI signatures` to match against persisted findings.")
            return
        }
        let candidates: [String] = [
            args.first,
            home + "/Library/Application Support/MacGuardPro/Signatures",
            "MacGuardPro/Resources/Signatures",
        ].compactMap { $0 as String? }
        // Load bundled signatures, then merge any on-disk directories
        // (explicit arg, Application Support feed dir, repo Resources).
        // Duplicates (same signature id) are skipped by SignatureDatabase.
        let db = SignatureDatabase()
        var sources: [String] = []
        if db.count > 0 {
            sources.append("bundled")
        }
        for dir in candidates where fm.fileExists(atPath: dir) {
            let before = db.count
            db.loadSignatures(from: URL(filePath: dir))
            if db.count > before {
                sources.append("\(dir) (+\(db.count - before))")
            }
        }
        guard db.count > 0 else {
            throw CLIError.invalidArgument("no signatures found (tried directories: \(candidates.joined(separator: ", "))) and no bundled signatures loaded")
        }
        print("Loaded \(db.count) signature(s) from: \(sources.joined(separator: ", "))")
        let findings = PersistenceManager.shared.loadFindings()
        if findings.isEmpty {
            print("No persisted findings to match. Run `MacGuardProCLI scan` first.")
            return
        }
        var matchCount = 0
        for finding in findings {
            for sig in db.matches(finding) {
                print("MATCH \(sig.name) [\(sig.severity.rawValue)] <- \(finding.title) (\(finding.scannerID))")
                matchCount += 1
            }
        }
        print("\(matchCount) signature match(es) across \(findings.count) finding(s)")
    }

    static func runSchedule(_ args: [String]) async throws {
        guard let secsStr = args.first, let seconds = Double(secsStr), seconds > 0 else {
            throw CLIError.invalidArgument("usage: schedule <seconds> [mode] [path]")
        }
        var mode: ScanMode = .quick
        if args.count > 1 {
            guard let parsed = ScanMode(rawValue: args[1]) else {
                throw CLIError.invalidArgument("unknown scan mode '\(args[1])' (try: quick, full, developer, wordpress, custom, scheduled)")
            }
            mode = parsed
        }
        let customPath = args.count > 2 ? args[2] : nil
        if mode == .custom && customPath == nil {
            throw CLIError.invalidArgument("usage: schedule <seconds> custom <path>")
        }
        let coordinator = ScanCoordinator(scanners: scanners(for: mode))
        let scheduler = ScanScheduler(coordinator: coordinator)
        scheduler.schedule(every: seconds, mode: mode, customPath: customPath)
        FileHandle.standardOutput.write(Data("Scheduled \(mode.displayName) scans every \(seconds)s. Ctrl-C to stop.\n".utf8))
        while !Task.isCancelled {
            try? await Task.sleep(nanoseconds: 1_000_000_000)
        }
    }

    static func runSettings(_ args: [String]) throws {
        let manager = PersistenceManager.shared
        let sub = args.first ?? "list"
        switch sub {
        case "list":
            let all = manager.loadSettings()
            if all.isEmpty {
                print("No settings stored.")
            } else {
                for entry in all.sorted(by: { $0.key < $1.key }) {
                    print("\(entry.key) = \(entry.value)")
                }
            }
        case "get":
            guard args.count >= 2 else { throw CLIError.invalidArgument("usage: settings get <key>") }
            if let value = manager.getSetting(key: args[1]) {
                print(value)
            } else {
                print("(unset)")
            }
        case "set":
            guard args.count >= 3 else { throw CLIError.invalidArgument("usage: settings set <key> <value...>") }
            manager.setSetting(key: args[1], value: args.dropFirst(2).joined(separator: " "))
            print("Set \(args[1])")
        case "delete":
            guard args.count >= 2 else { throw CLIError.invalidArgument("usage: settings delete <key>") }
            manager.deleteSetting(key: args[1])
            print("Deleted \(args[1])")
        default:
            throw CLIError.invalidArgument("usage: settings [list|get <key>|set <key> <value>|delete <key>]")
        }
    }

    static func runInstallSchedule() throws {
        let coordinator = ScanCoordinator(scanners: defaultScanners())
        let scheduler = ScanScheduler(coordinator: coordinator)
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        let plistPath = home + "/Library/LaunchAgents/com.macguardpro.scheduler.plist"
        try scheduler.writeLaunchAgent(plistPath: plistPath)
        print("LaunchAgent written: \(plistPath)")
        print("Load it with: launchctl load \(plistPath)")
        print("(Runs `MacGuardProCLI scan` daily at 02:00; logs to ~/Library/Application Support/MacGuardPro/scan.log)")
    }
}
