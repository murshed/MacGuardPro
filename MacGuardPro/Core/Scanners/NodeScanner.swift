import CryptoKit
import Foundation

public struct NodeScanner: SecurityScanner {
    public init() {}
    public var id: String { "NodeScanner" }
    public var displayName: String { "Node.js & npm Scanner" }
    
    public func scan(context: ScanContext) async throws -> [ScanFinding] {
        var findings: [ScanFinding] = []
        
        // Find Node.js installations
        let nodePaths = findNodePaths()
        
        for _ in nodePaths {
            // Check global packages
            let npmRoot = runCommand("/usr/bin/env", "npm", "root", "-g")
            if !npmRoot.isEmpty {
                let globalFindings = scanNodeModules(npmRoot, isGlobal: true)
                findings.append(contentsOf: globalFindings)
            }
        }
        
        // Find local node_modules in project directories
        let projectDirs = findProjectDirectories()
        for projectDir in projectDirs {
            let nodeModulesPath = (projectDir as NSString).appendingPathComponent("node_modules")
            if FileManager.default.fileExists(atPath: nodeModulesPath) {
                let localFindings = scanNodeModules(nodeModulesPath, isGlobal: false)
                findings.append(contentsOf: localFindings)
                
                // Check package.json scripts
                let packageJsonPath = (projectDir as NSString).appendingPathComponent("package.json")
                let scriptFindings = scanPackageJsonScripts(packageJsonPath)
                findings.append(contentsOf: scriptFindings)
                
                // Run npm audit
                let auditFindings = runNpmAudit(projectDir)
                findings.append(contentsOf: auditFindings)
            }
        }
        
        return findings
    }
    
    private func findNodePaths() -> [String] {
        var paths: [String] = []
        
        // Common locations
        let candidates = [
            "/usr/local/bin/node",
            "/opt/homebrew/bin/node",
            (NSHomeDirectory() as NSString).appendingPathComponent(".nvm/versions/node"),
        ]
        
        for candidate in candidates {
            if FileManager.default.isExecutableFile(atPath: candidate) {
                paths.append(candidate)
            }
        }
        
        // Also check which node
        let whichPath = runCommand("/usr/bin/which", "node")
        if !whichPath.isEmpty {
            paths.append(whichPath.trimmingCharacters(in: .whitespacesAndNewlines))
        }
        
        return paths
    }
    
    private func findProjectDirectories() -> [String] {
        var dirs: [String] = []
        
        let candidates = [
            (NSHomeDirectory() as NSString).appendingPathComponent("projects"),
            (NSHomeDirectory() as NSString).appendingPathComponent("Sites"),
            (NSHomeDirectory() as NSString).appendingPathComponent("www"),
            (NSHomeDirectory() as NSString).appendingPathComponent("code"),
            (NSHomeDirectory() as NSString).appendingPathComponent("Development"),
        ]
        
        for candidate in candidates {
            if FileManager.default.fileExists(atPath: candidate) {
                dirs.append(candidate)
            }
        }
        
        return dirs
    }
    
    private func scanNodeModules(_ path: String, isGlobal: Bool) -> [ScanFinding] {
        var findings: [ScanFinding] = []
        
        // Check for known malicious packages (curated denylist: compromised/typosquat names)
        let knownMalicious = [
            "event-stream",  // Known compromised
            "flatmap-stream", // Malicious dependency
            "crossenv", // Typosquat of cross-env
            "expressws", // Typosquat of ws
        ]
        
        do {
            let contents = try FileManager.default.contentsOfDirectory(atPath: path)
            
            for item in contents {
                if knownMalicious.contains(item) {
                    let finding = ScanFinding(
                        scannerID: id,
                        severity: .critical,
                        category: .maliciousPackage,
                        title: "Known Malicious Package",
                        detail: "Found known malicious npm package: \(item) in \(isGlobal ? "global" : "local") node_modules",
                        filePath: (path as NSString).appendingPathComponent(item),
                        sha256: nil,
                        processID: nil,
                        evidence: ["Package name matches known malicious package"],
                        recommendedAction: .quarantine,
                        timestamp: Date()
                    )
                    findings.append(finding)
                }
                
                // Check for suspicious binaries in node_modules/.bin
                if item == ".bin" {
                    let binPath = (path as NSString).appendingPathComponent(item)
                    let binFindings = scanBinDirectory(binPath)
                    findings.append(contentsOf: binFindings)
                }
            }
        } catch {
            // Skip unreadable
        }
        
        return findings
    }
    
    private func scanBinDirectory(_ path: String) -> [ScanFinding] {
        var findings: [ScanFinding] = []
        
        do {
            let contents = try FileManager.default.contentsOfDirectory(atPath: path)
            
            for item in contents {
                let itemPath = (path as NSString).appendingPathComponent(item)
                
                // Check if it's an executable (not a symlink to node)
                let attrs = try? FileManager.default.attributesOfItem(atPath: itemPath)
                if let fileType = attrs?[.type] as? FileAttributeType, fileType == .typeRegular {
                    if FileManager.default.isExecutableFile(atPath: itemPath) {
                        // This is an executable - could be suspicious if not expected
                        let finding = ScanFinding(
                            scannerID: id,
                            severity: .low,
                            category: .informational,
                            title: "Executable in node_modules/.bin",
                            detail: "Found executable: \(item) in node_modules/.bin",
                            filePath: itemPath,
                            sha256: try? sha256OfFile(itemPath),
                            processID: nil,
                            evidence: ["Executable binary in .bin directory"],
                            recommendedAction: .investigate,
                            timestamp: Date()
                        )
                        findings.append(finding)
                    }
                }
            }
        } catch {
            // Skip
        }
        
        return findings
    }
    
    private func scanPackageJsonScripts(_ path: String) -> [ScanFinding] {
        var findings: [ScanFinding] = []
        
        do {
            let data = try Data(contentsOf: URL(filePath: path))
            let json = try JSONSerialization.jsonObject(with: data) as? [String: Any]
            
            if let scripts = json?["scripts"] as? [String: String] {
                let suspiciousScripts = ["preinstall", "install", "postinstall", "prepublish", "prepare"]
                
                for (name, command) in scripts {
                    if suspiciousScripts.contains(name) {
                        var indicators: [String] = []
                        
                        // Check for download + execute patterns
                        if command.contains("curl") || command.contains("wget") {
                            indicators.append("Downloads from internet")
                        }
                        if command.contains("eval") || command.contains("base64") {
                            indicators.append("Uses eval/obfuscation")
                        }
                        if command.contains("chmod +x") || command.contains("exec") {
                            indicators.append("Executes binaries")
                        }
                        if command.contains("node -e") || command.contains("node --eval") {
                            indicators.append("Inline node execution")
                        }
                        
                        if !indicators.isEmpty {
                            let severity: ThreatSeverity = indicators.count >= 2 ? .medium : .low
                            let finding = ScanFinding(
                                scannerID: id,
                                severity: severity,
                                category: .suspiciousScript,
                                title: "Suspicious npm Script",
                                detail: "Script '\(name)' in package.json contains: \(indicators.joined(separator: ", "))",
                                filePath: path,
                                sha256: nil,
                                processID: nil,
                                evidence: indicators,
                                recommendedAction: severity >= .medium ? .investigate : .monitor,
                                timestamp: Date()
                            )
                            findings.append(finding)
                        }
                    }
                }
            }
        } catch {
            // Skip unreadable
        }
        
        return findings
    }
    
    /// Parse npm audit JSON in the npm >= 7 format ("vulnerabilities" keyed
    /// by package name). npm v6 "advisories" is handled by the caller.
    private func npmVulnerabilities(from json: [String: Any], path: String) -> [ScanFinding] {
        var findings: [ScanFinding] = []
        guard let vulns = json["vulnerabilities"] as? [String: Any] else { return findings }
        for (name, raw) in vulns {
            guard let v = raw as? [String: Any],
                  let severity = v["severity"] as? String else { continue }
            let sev: ThreatSeverity = switch severity {
            case "critical": .critical
            case "high": .high
            case "moderate": .medium
            case "low": .low
            default: .info
            }
            if sev == .info { continue }  // skip noise-level advisories
            findings.append(ScanFinding(
                scannerID: id,
                severity: sev,
                category: .vulnerableDependency,
                title: "npm Vulnerability: \(name)",
                detail: "Vulnerable package \(name) (\(severity)) reported by npm audit in \(path)",
                filePath: path,
                sha256: nil,
                processID: nil,
                evidence: ["npm audit: \(name) \(severity)"],
                recommendedAction: .investigate,
                timestamp: Date()
            ))
        }
        return findings
    }
    
    
    private func runNpmAudit(_ path: String) -> [ScanFinding] {
        var findings: [ScanFinding] = []
        
        // Run npm audit --json
        let process = Process()
        process.executableURL = URL(filePath: "/usr/bin/env")
        process.arguments = ["npm", "audit", "--json"]
        process.currentDirectoryURL = URL(filePath: path)
        
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = pipe
        
        do {
            try process.run()
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            if let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
                findings.append(contentsOf: npmVulnerabilities(from: json, path: path))
                if let advisories = json["advisories"] as? [String: Any] {
                
                for (_, advisory) in advisories {
                    if let adv = advisory as? [String: Any],
                       let severity = adv["severity"] as? String,
                       let title = adv["title"] as? String,
                       let module = adv["module_name"] as? String {
                        
                        let sev: ThreatSeverity = switch severity {
                        case "critical": .critical
                        case "high": .high
                        case "moderate": .medium
                        case "low": .low
                        default: .info
                        }
                        
                        let finding = ScanFinding(
                            scannerID: id,
                            severity: sev,
                            category: .vulnerableDependency,
                            title: "npm Vulnerability: \(title)",
                            detail: "Vulnerability in \(module) - \(title)",
                            filePath: path,
                            sha256: nil,
                            processID: nil,
                            evidence: ["npm audit: \(title)"],
                            recommendedAction: .investigate,
                            timestamp: Date()
                        )
                        findings.append(finding)
                    }
                }
                }
            }
        } catch {
            // Skip if npm audit fails
        }
        
        return findings
    }
    
    private func runCommand(_ args: String...) -> String {
        let process = Process()
        process.executableURL = URL(filePath: args[0])
        process.arguments = Array(args.dropFirst())
        
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = pipe
        
        do {
            try process.run()
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            return String(data: data, encoding: .utf8) ?? ""
        } catch {
            return ""
        }
    }
    
    private func sha256OfFile(_ path: String) throws -> String? {
        let fileURL = URL(filePath: path)
        let data = try Data(contentsOf: fileURL)
        let digest = SHA256.hash(data: data)
        return digest.map { String(format: "%02x", $0) }.joined()
    }
}