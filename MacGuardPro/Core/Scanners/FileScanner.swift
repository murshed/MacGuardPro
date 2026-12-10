import CryptoKit
import Foundation

public struct FileScanner: SecurityScanner {
    public init() {}
    public var id: String { "FileScanner" }
    public var displayName: String { "File Scanner" }
    
    public func scan(context: ScanContext) async throws -> [ScanFinding] {
        var findings: [ScanFinding] = []
        
        // Quick scan paths
        switch context.mode {
        case .quick, .scheduled:
            let quickPaths = [
                "/Applications",
                "/Library/LaunchAgents",
                "/usr/local/bin",
                NSHomeDirectory() + "/Applications",
                NSHomeDirectory() + "/Library/LaunchAgents",
            ]
            
            for path in quickPaths {
                let pathFindings = try await scanDirectory(path, context: context)
                findings.append(contentsOf: pathFindings)
            }
            
        case .full, .deep:
            let fullPaths = [
                "/Applications",
                "/Library/Application Support",
                "/Library/LaunchAgents",
                "/Library/LaunchDaemons",
                "/usr/local/bin",
                "/opt/homebrew",
                "/usr/bin",
                "/bin",
                NSHomeDirectory() + "/Applications",
                NSHomeDirectory() + "/Library/Application Support",
                NSHomeDirectory() + "/Library/LaunchAgents",
                NSHomeDirectory() + "/Downloads",
                NSHomeDirectory() + "/Desktop",
                NSHomeDirectory() + "/Documents",
            ]
            
            for path in fullPaths {
                let pathFindings = try await scanDirectory(path, context: context)
                findings.append(contentsOf: pathFindings)
            }
            
        case .developer:
            let devPaths = [
                NSHomeDirectory() + "/.npm",
                NSHomeDirectory() + "/.nvm",
                NSHomeDirectory() + "/projects",
                NSHomeDirectory() + "/.local",
                NSHomeDirectory() + "/go",
            ]
            for path in devPaths {
                let pathFindings = try await scanDirectory(path, context: context)
                findings.append(contentsOf: pathFindings)
            }
            
        case .wordpress:
            let wpPaths = [
                NSHomeDirectory() + "/Sites",
                NSHomeDirectory() + "/projects",
            ]
            for path in wpPaths {
                let pathFindings = try await scanDirectory(path, context: context)
                findings.append(contentsOf: pathFindings)
            }
            
        case .custom:
            if let customPath = context.customPath {
                findings.append(contentsOf: try await scanDirectory(customPath, context: context))
            }
        }
        
        return findings
    }
    
    private func scanDirectory(_ path: String, context: ScanContext) async throws -> [ScanFinding] {
        var results: [ScanFinding] = []
        if isExcluded(path, context: context) { return results }
        
        if !FileManager.default.isReadableFile(atPath: path) && !FileManager.default.fileExists(atPath: path) {
            let finding = ScanFinding(
                scannerID: id,
                severity: .low,
                category: .misconfiguration,
                title: "Inaccessible Path",
                detail: "Could not access path: \(path)",
                filePath: path,
                sha256: nil,
                processID: nil,
                evidence: ["Path inaccessible or denied"],
                recommendedAction: .ignore,
                timestamp: Date()
            )
            results.append(finding)
            return results
        }
        
        do {
            let contents = try FileManager.default.contentsOfDirectory(atPath: path)
            
            for item in contents {
                if ["node_modules", ".git", ".xcresult"].contains(item.lowercased()) {
                    continue
                }
                
                let itemPath = (path as NSString).appendingPathComponent(item)
                if isExcluded(itemPath, context: context) { continue }
                
                if item.hasSuffix(".php") {
                    results.append(contentsOf: try await scanPHPFile(itemPath, context: context))
                } else if item.hasSuffix(".js") || item.hasSuffix(".ts") {
                    results.append(contentsOf: try await scanScriptFile(itemPath, context: context))
                } else if item.hasSuffix(".sh") {
                    results.append(contentsOf: try await scanShellScript(itemPath, context: context))
                } else if item.hasSuffix(".pkg") || item.hasSuffix(".dmg") {
                    let finding = ScanFinding(
                        scannerID: id,
                        severity: .low,
                        category: .malware,
                        title: "Archive File",
                        detail: "Found archive file: \(item)",
                        filePath: itemPath,
                        sha256: try? sha256OfFile(itemPath),
                        processID: nil,
                        evidence: ["Archive file found"],
                        recommendedAction: .investigate,
                        timestamp: Date()
                    )
                    results.append(finding)
                }
                
                var isDir: ObjCBool = false
                if FileManager.default.fileExists(atPath: itemPath, isDirectory: &isDir) && isDir.boolValue {
                    results.append(contentsOf: try await scanDirectory(itemPath, context: context))
                }
            }
        } catch {
            let finding = ScanFinding(
                scannerID: id,
                severity: .low,
                category: .misconfiguration,
                title: "Scan Error",
                detail: "Error scanning directory \(path): \(error.localizedDescription)",
                filePath: path,
                sha256: nil,
                processID: nil,
                evidence: ["Error: \(error.localizedDescription)"],
                recommendedAction: .ignore,
                timestamp: Date()
            )
            results.append(finding)
        }
        
        return results
    }
    
    private func scanPHPFile(_ path: String, context: ScanContext) async throws -> [ScanFinding] {
        var results: [ScanFinding] = []
        
        do {
            let data = try Data(contentsOf: URL(filePath: path))
            let content = String(data: data, encoding: .utf8) ?? ""
            
            var matchedIndicators: [String] = []
            
            // base64_decode + eval
            if content.contains("eval(") && content.contains("base64_decode(") {
                matchedIndicators.append("eval(base64_decode(...))")
            }
            // gzinflate + eval
            if content.contains("eval(") && content.contains("gzinflate(") {
                matchedIndicators.append("eval(gzinflate(...))")
            }
            // str_rot13 + eval
            if content.contains("eval(") && content.contains("str_rot13(") {
                matchedIndicators.append("eval(str_rot13(...))")
            }
            // hex2bin + eval
            if content.contains("eval(") && content.contains("hex2bin(") {
                matchedIndicators.append("hex2bin + eval pattern")
            }
            // preg_replace /e modifier
            if content.contains("preg_replace(") && content.contains("/e") {
                matchedIndicators.append("preg_replace /e modifier")
            }
            // GLOBALS + exec/system/passthru
            if content.contains("GLOBALS[") && (content.contains("exec(") || content.contains("system(") || content.contains("passthru(")) {
                matchedIndicators.append("Global variable + exec pattern")
            }
            
            if matchedIndicators.count >= 2 {
                let finding = ScanFinding(
                    scannerID: id,
                    severity: .medium,
                    category: .malware,
                    title: "Suspicious PHP Code",
                    detail: "File contains \(matchedIndicators.joined(separator: ", ")) patterns",
                    filePath: path,
                    sha256: try? sha256OfFile(path),
                    processID: nil,
                    evidence: matchedIndicators,
                    recommendedAction: .investigate,
                    timestamp: Date()
                )
                results.append(finding)
            } else if matchedIndicators.count == 1 {
                let finding = ScanFinding(
                    scannerID: id,
                    severity: .low,
                    category: .informational,
                    title: "Potentially Obfuscated PHP",
                    detail: "File contains: \(matchedIndicators.first ?? "")",
                    filePath: path,
                    sha256: try? sha256OfFile(path),
                    processID: nil,
                    evidence: matchedIndicators,
                    recommendedAction: .monitor,
                    timestamp: Date()
                )
                results.append(finding)
            }
        } catch {
            results.append(ScanFinding(
                scannerID: id,
                severity: .low,
                category: .informational,
                title: "Read Error",
                detail: "Could not read PHP file: \(path)",
                filePath: path,
                sha256: nil,
                processID: nil,
                evidence: ["Error reading file: \(error.localizedDescription)"],
                recommendedAction: .ignore,
                timestamp: Date()
            ))
        }
        
        return results
    }
    
    private func scanScriptFile(_ path: String, context: ScanContext) async throws -> [ScanFinding] {
        var results: [ScanFinding] = []
        
        do {
            let data = try Data(contentsOf: URL(filePath: path))
            let content = String(data: data, encoding: .utf8) ?? ""
            
            var matchedIndicators: [String] = []
            
            if content.contains("eval(") {
                matchedIndicators.append("eval() usage")
            }
            
            // Large base64 block (80+ chars)
            let base64Pattern = "[A-Za-z0-9+/]{80,}={0,2}"
            if let regex = try? NSRegularExpression(pattern: base64Pattern) {
                if regex.firstMatch(in: content, range: NSRange(location: 0, length: content.utf16.count)) != nil {
                    matchedIndicators.append("Large base64 block")
                }
            }
            
            if content.contains("shell_exec") || content.contains("system(") || content.contains("passthru(") {
                matchedIndicators.append("System command execution")
            }
            
            if matchedIndicators.count >= 2 {
                let finding = ScanFinding(
                    scannerID: id,
                    severity: .medium,
                    category: .malware,
                    title: "Suspicious Script",
                    detail: "Script contains: \(matchedIndicators.joined(separator: ", "))",
                    filePath: path,
                    sha256: try? sha256OfFile(path),
                    processID: nil,
                    evidence: matchedIndicators,
                    recommendedAction: .investigate,
                    timestamp: Date()
                )
                results.append(finding)
            }
        } catch {
            results.append(ScanFinding(
                scannerID: id,
                severity: .low,
                category: .informational,
                title: "Read Error",
                detail: "Could not read script file: \(path)",
                filePath: path,
                sha256: nil,
                processID: nil,
                evidence: ["Error reading file: \(error.localizedDescription)"],
                recommendedAction: .ignore,
                timestamp: Date()
            ))
        }
        
        return results
    }
    
    private func scanShellScript(_ path: String, context: ScanContext) async throws -> [ScanFinding] {
        var results: [ScanFinding] = []
        
        do {
            let data = try Data(contentsOf: URL(filePath: path))
            let content = String(data: data, encoding: .utf8) ?? ""
            
            var matchedIndicators: [String] = []
            
            // Reverse shell patterns
            if content.contains("nc ") || content.contains("netcat") || content.contains("bash -i") {
                matchedIndicators.append("Reverse shell pattern")
            }
            // Download payloads
            if content.contains("wget") || content.contains("curl http") {
                matchedIndicators.append("Download payload")
            }
            // Background execution
            if content.contains("nohup") || content.contains("&>") {
                matchedIndicators.append("Background execution")
            }
            
            if matchedIndicators.count >= 2 {
                let finding = ScanFinding(
                    scannerID: id,
                    severity: .medium,
                    category: .malware,
                    title: "Suspicious Shell Script",
                    detail: "Script contains: \(matchedIndicators.joined(separator: ", "))",
                    filePath: path,
                    sha256: try? sha256OfFile(path),
                    processID: nil,
                    evidence: matchedIndicators,
                    recommendedAction: .investigate,
                    timestamp: Date()
                )
                results.append(finding)
            }
        } catch {
            results.append(ScanFinding(
                scannerID: id,
                severity: .low,
                category: .informational,
                title: "Read Error",
                detail: "Could not read shell script: \(path)",
                filePath: path,
                sha256: nil,
                processID: nil,
                evidence: ["Error reading file: \(error.localizedDescription)"],
                recommendedAction: .ignore,
                timestamp: Date()
            ))
        }
        
        return results
    }
    
    private func isExcluded(_ path: String, context: ScanContext) -> Bool {
        for excluded in context.excludedPaths {
            let trimmed = excluded.hasSuffix("/") ? String(excluded.dropLast()) : excluded
            if path == trimmed || path.hasPrefix(trimmed + "/") { return true }
        }
        return false
    }
    
    private func sha256OfFile(_ path: String) throws -> String? {
        let fileURL = URL(filePath: path)
        let data = try Data(contentsOf: fileURL)
        let digest = SHA256.hash(data: data)
        return digest.map { String(format: "%02x", $0) }.joined()
    }
}