import CryptoKit
import Foundation

public struct StartupInspector: SecurityScanner {
    public init() {}
    public var id: String { "StartupInspector" }
    public var displayName: String { "Startup Items Inspector" }
    
    public func scan(context: ScanContext) async throws -> [ScanFinding] {
        var findings: [ScanFinding] = []
        
        // LaunchAgents and LaunchDaemons paths
        let launchPaths = [
            "/Library/LaunchAgents",
            "/Library/LaunchDaemons",
            NSHomeDirectory() + "/Library/LaunchAgents",
        ]
        
        for launchPath in launchPaths {
            if FileManager.default.fileExists(atPath: launchPath) {
                do {
                    let contents = try FileManager.default.contentsOfDirectory(atPath: launchPath)
                    
                    for plistFile in contents where plistFile.hasSuffix(".plist") {
                        let fullPath = (launchPath as NSString).appendingPathComponent(plistFile)
                        let plistFindings = try await scanLaunchPlist(fullPath, context: context)
                        findings.append(contentsOf: plistFindings)
                    }
                } catch {
                    findings.append(ScanFinding(
                        scannerID: id,
                        severity: .low,
                        category: .informational,
                        title: "Cannot Read Launch Directory",
                        detail: "Error reading \(launchPath): \(error.localizedDescription)",
                        filePath: launchPath,
                        sha256: nil,
                        processID: nil,
                        evidence: [error.localizedDescription],
                        recommendedAction: .ignore,
                        timestamp: Date()
                    ))
                }
            }
        }
        
        // Login Items via ServiceManagement (macOS 13+)
        let loginItemFindings = try await scanLoginItems(context: context)
        findings.append(contentsOf: loginItemFindings)
        
        // Cron jobs
        let cronFindings = try await scanCronJobs(context: context)
        findings.append(contentsOf: cronFindings)
        
        // Shell startup files
        let shellFindings = try await scanShellStartupFiles(context: context)
        findings.append(contentsOf: shellFindings)
        
        return findings
    }
    
    private func scanLaunchPlist(_ path: String, context: ScanContext) async throws -> [ScanFinding] {
        var results: [ScanFinding] = []
        
        do {
            let data = try Data(contentsOf: URL(filePath: path))
            let plist = try PropertyListSerialization.propertyList(from: data, options: [], format: nil)
            
            guard let dict = plist as? [String: Any] else { return results }
            
            let label = dict["Label"] as? String ?? "Unknown"
            let program = dict["Program"] as? String
            let programArgs = dict["ProgramArguments"] as? [String]
            let runAtLoad = dict["RunAtLoad"] as? Bool ?? false
            let startInterval = dict["StartInterval"] as? Int
            
            // Determine executable path
            var executablePath: String?
            if let program = program {
                executablePath = program
            } else if let args = programArgs, !args.isEmpty {
                executablePath = args[0]
            } else {
                executablePath = nil
            }
            
            // Check if executable exists
            var exists = false
            var isSigned = false
            var isNotarized = false
            
            if let exePath = executablePath {
                let absPath = (exePath as NSString).expandingTildeInPath
                exists = FileManager.default.fileExists(atPath: absPath)
                
                // Check code signature
                let (signed, notarized) = checkCodeSignature(absPath)
                isSigned = signed
                isNotarized = notarized
            }
            
            // Assessment
            var severity: ThreatSeverity = .info
            var evidence: [String] = []
            
            if !exists {
                severity = .high
                evidence.append("Referenced executable does not exist (broken persistence)")
            }
            
            if let exePath = executablePath {
                let isInTemp = exePath.contains("/tmp") || exePath.contains("/private/tmp") || exePath.contains("/var/folders")
                if isInTemp {
                    severity = max(severity, .medium)
                    evidence.append("Executable in temporary directory")
                }
            }
            
            if !isSigned {
                severity = max(severity, .low)
                evidence.append("Executable is not code signed")
            }
            
            if !isNotarized && isSigned {
                evidence.append("Executable is signed but not notarized")
            }
            
            if runAtLoad {
                evidence.append("RunAtLoad = true")
            }
            
            if let interval = startInterval {
                evidence.append("StartInterval = \(interval)s")
            }
            
            let finding = ScanFinding(
                scannerID: id,
                severity: severity,
                category: .unauthorizedPersistence,
                title: "Launch Item: \(label)",
                detail: "Launch agent/daemon found at \(path)",
                filePath: path,
                sha256: nil,
                processID: nil,
                evidence: evidence,
                recommendedAction: severity >= .medium ? .investigate : .monitor,
                timestamp: Date()
            )
            results.append(finding)
            
        } catch {
            results.append(ScanFinding(
                scannerID: id,
                severity: .low,
                category: .informational,
                title: "Plist Parse Error",
                detail: "Could not parse \(path): \(error.localizedDescription)",
                filePath: path,
                sha256: nil,
                processID: nil,
                evidence: [error.localizedDescription],
                recommendedAction: .ignore,
                timestamp: Date()
            ))
        }
        
        return results
    }
    
    private func scanLoginItems(context: ScanContext) async throws -> [ScanFinding] {
        let results: [ScanFinding] = []
        
        // Use SMAppService to get login items (macOS 13+)
        if #available(macOS 13.0, *) {
            // This would use ServiceManagement framework
            // For now, return empty
        }
        
        return results
    }
    
    private func scanCronJobs(context: ScanContext) async throws -> [ScanFinding] {
        var results: [ScanFinding] = []
        
        // Check user crontab
        let task = Process()
        task.executableURL = URL(filePath: "/usr/bin/crontab")
        task.arguments = ["-l"]
        
        let pipe = Pipe()
        task.standardOutput = pipe
        task.standardError = pipe
        
        do {
            try task.run()
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            task.waitUntilExit()
            let output = String(data: data, encoding: .utf8) ?? ""
            
            if task.terminationStatus == 0 && !output.isEmpty {
                let lines = output.components(separatedBy: .newlines)
                    .map { $0.trimmingCharacters(in: .whitespaces) }
                    .filter { !$0.isEmpty && !$0.hasPrefix("#") }
                
                for line in lines {
                    let finding = ScanFinding(
                        scannerID: id,
                        severity: .low,
                        category: .unauthorizedPersistence,
                        title: "Cron Job Found",
                        detail: "Cron entry: \(line)",
                        filePath: "crontab",
                        sha256: nil,
                        processID: nil,
                        evidence: ["Cron job entry found"],
                        recommendedAction: .investigate,
                        timestamp: Date()
                    )
                    results.append(finding)
                }
            }
        } catch {
            // No crontab or error
        }
        
        return results
    }
    
    private func scanShellStartupFiles(context: ScanContext) async throws -> [ScanFinding] {
        var results: [ScanFinding] = []
        
        let shellFiles = [
            "~/.zshrc",
            "~/.bash_profile",
            "~/.zprofile",
            "~/.profile",
            "~/.bashrc",
        ]
        
        for file in shellFiles {
            let expanded = (file as NSString).expandingTildeInPath
            if FileManager.default.fileExists(atPath: expanded) {
                do {
                    let content = try String(contentsOfFile: expanded)
                    
                    var suspiciousLines: [String] = []
                    
                    for (idx, line) in content.components(separatedBy: .newlines).enumerated() {
                        let trimmed = line.trimmingCharacters(in: .whitespaces)
                        
                        // Check for suspicious patterns in shell config
                        if trimmed.hasPrefix("export PATH=") && (trimmed.contains("/tmp") || trimmed.contains("/private/tmp")) {
                            suspiciousLines.append("Line \(idx+1): PATH modification with temp dir")
                        }
                        if trimmed.contains("eval ") && (trimmed.contains("curl") || trimmed.contains("wget")) {
                            suspiciousLines.append("Line \(idx+1): eval with download command")
                        }
                        if trimmed.contains("source ") && trimmed.contains("/tmp") {
                            suspiciousLines.append("Line \(idx+1): sourcing from /tmp")
                        }
                    }
                    
                    if !suspiciousLines.isEmpty {
                        let finding = ScanFinding(
                            scannerID: id,
                            severity: .low,
                            category: .unauthorizedPersistence,
                            title: "Suspicious Shell Config",
                            detail: "Shell startup file \(file) contains suspicious entries",
                            filePath: expanded,
                            sha256: try? sha256OfFile(expanded),
                            processID: nil,
                            evidence: suspiciousLines,
                            recommendedAction: .investigate,
                            timestamp: Date()
                        )
                        results.append(finding)
                    }
                } catch {
                    // Skip unreadable files
                }
            }
        }
        
        return results
    }
    
    private func checkCodeSignature(_ path: String) -> (signed: Bool, notarized: Bool) {
        let task = Process()
        task.executableURL = URL(filePath: "/usr/bin/codesign")
        task.arguments = ["-dv", "--verbose=4", path]
        let pipe = Pipe()
        task.standardOutput = pipe
        task.standardError = pipe
        
        do {
            try task.run()
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            task.waitUntilExit()
            let output = String(data: data, encoding: .utf8) ?? ""
            let signed = task.terminationStatus == 0
            let notarized = task.terminationStatus == 0 && output.contains("notarized")
            
            return (signed, notarized)
        } catch {
            return (false, false)
        }
    }
    
    private func sha256OfFile(_ path: String) throws -> String? {
        let fileURL = URL(filePath: path)
        let data = try Data(contentsOf: fileURL)
        let digest = SHA256.hash(data: data)
        return digest.map { String(format: "%02x", $0) }.joined()
    }
}