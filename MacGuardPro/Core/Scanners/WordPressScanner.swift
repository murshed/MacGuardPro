import CryptoKit
import Foundation

/// WordPress security scanner.
///
/// Locates WordPress installs (directories containing wp-config.php) under
/// common web roots and checks per install:
/// - wp-config.php security salts empty/default/too short,
/// - WP_DEBUG enabled in production,
/// - executable PHP files under wp-content/uploads (classic malware drop),
/// - suspicious PHP (eval/shell functions/base64 payloads) in plugins/themes.
///
/// This replaces a stub implementation whose scan() unconditionally
/// returned an empty result.
public struct WordPressScanner: SecurityScanner {
    public init() {}
    public var id: String { "WordPressScanner" }
    public var displayName: String { "WordPress Security Scanner" }
    
    private let maxInstalls = 20
    private let maxPhpFilesPerInstall = 300
    
    public func scan(context: ScanContext) async throws -> [ScanFinding] {
        var findings: [ScanFinding] = []
        for install in findInstalls() {
            findings.append(contentsOf: scanInstall(install))
        }
        return findings
    }
    
    // MARK: - Discovery
    
    private func candidateRoots() -> [String] {
        let home = NSHomeDirectory()
        return [
            home + "/Sites",
            home + "/projects",
            home + "/code",
            home + "/www",
            "/Library/WebServer/Documents",
        ]
    }
    
    private func findInstalls() -> [String] {
        var installs: [String] = []
        var seen = Set<String>()
        let fm = FileManager.default
        
        func consider(_ dir: String) {
            let normalized = (dir as NSString).standardizingPath
            guard !seen.contains(normalized), isInstall(normalized) else { return }
            seen.insert(normalized)
            installs.append(normalized)
        }
        
        for root in candidateRoots() {
            guard fm.fileExists(atPath: root) else { continue }
            consider(root)
            if let contents = try? fm.contentsOfDirectory(atPath: root) {
                for item in contents {
                    let sub = (root as NSString).appendingPathComponent(item)
                    var isDir: ObjCBool = false
                    if fm.fileExists(atPath: sub, isDirectory: &isDir), isDir.boolValue {
                        consider(sub)
                    }
                    if installs.count >= maxInstalls { return installs }
                }
            }
            if installs.count >= maxInstalls { break }
        }
        return installs
    }
    
    private func isInstall(_ dir: String) -> Bool {
        FileManager.default.fileExists(atPath: (dir as NSString).appendingPathComponent("wp-config.php"))
    }
    
    // MARK: - Per-install checks
    
    private func scanInstall(_ install: String) -> [ScanFinding] {
        var findings: [ScanFinding] = []
        let fm = FileManager.default
        
        // Orientation: identify the install and version.
        let version = wpVersion(install)
        let versionSuffix = version.map { " (WordPress \($0))" } ?? ""
        findings.append(ScanFinding(
            scannerID: id,
            severity: .info,
            category: .wordpressIssue,
            title: "WordPress Install Found",
            detail: "WordPress install at \(install)\(versionSuffix)",
            filePath: install,
            sha256: nil,
            processID: nil,
            evidence: ["wp-config.php present"],
            recommendedAction: .ignore,
            timestamp: Date()
        ))
        
        // wp-config.php checks.
        let configPath = (install as NSString).appendingPathComponent("wp-config.php")
        if let config = try? String(contentsOfFile: configPath, encoding: .utf8) {
            findings.append(contentsOf: checkConfig(config, configPath: configPath))
        }
        
        // PHP files under uploads should never contain executable code.
        let uploads = (install as NSString).appendingPathComponent("wp-content/uploads")
        if fm.fileExists(atPath: uploads) {
            for file in phpFiles(in: uploads, maxFiles: 50) {
                findings.append(ScanFinding(
                    scannerID: id,
                    severity: .high,
                    category: .wordpressIssue,
                    title: "PHP File in Uploads Directory",
                    detail: "Executable PHP file under wp-content/uploads: \(file)",
                    filePath: file,
                    sha256: try? sha256OfFile(file),
                    processID: nil,
                    evidence: ["PHP files in uploads are a common malware indicator"],
                    recommendedAction: .quarantine,
                    timestamp: Date()
                ))
            }
        }
        
        // Suspicious PHP in plugins/themes.
        for sub in ["wp-content/plugins", "wp-content/themes"] {
            let base = (install as NSString).appendingPathComponent(sub)
            guard fm.fileExists(atPath: base) else { continue }
            let kindName = sub.contains("plugins") ? "Plugin" : "Theme"
            for file in phpFiles(in: base, maxFiles: maxPhpFilesPerInstall) {
                guard let content = try? String(contentsOfFile: file, encoding: .utf8) else { continue }
                let indicators = suspiciousIndicators(in: content)
                if indicators.count >= 2 {
                    findings.append(ScanFinding(
                        scannerID: id,
                        severity: .high,
                        category: .malware,
                        title: "Suspicious PHP in \(kindName)",
                        detail: "File contains \(indicators.count) suspicious patterns: \(indicators.joined(separator: ", "))",
                        filePath: file,
                        sha256: try? sha256OfFile(file),
                        processID: nil,
                        evidence: indicators,
                        recommendedAction: .quarantine,
                        timestamp: Date()
                    ))
                } else if indicators.count == 1 {
                    findings.append(ScanFinding(
                        scannerID: id,
                        severity: .low,
                        category: .wordpressIssue,
                        title: "Potentially Suspicious PHP",
                        detail: "File contains: \(indicators.first ?? "")",
                        filePath: file,
                        sha256: try? sha256OfFile(file),
                        processID: nil,
                        evidence: indicators,
                        recommendedAction: .ignore,
                        timestamp: Date()
                    ))
                }
            }
        }
        
        return findings
    }
    
    private func checkConfig(_ config: String, configPath: String) -> [ScanFinding] {
        var findings: [ScanFinding] = []
        
        let saltKeys = ["AUTH_KEY", "SECURE_AUTH_KEY", "LOGGED_IN_KEY", "NONCE_KEY",
                        "AUTH_SALT", "SECURE_AUTH_SALT", "LOGGED_IN_SALT", "NONCE_SALT"]
        let weakSalts = saltKeys.filter { key in
            guard let value = configValue(config, define: key) else { return true }
            return value.isEmpty || value == "put your unique phrase here" || value.count < 32
        }
        if !weakSalts.isEmpty {
            findings.append(ScanFinding(
                scannerID: id,
                severity: .medium,
                category: .wordpressIssue,
                title: "Weak WordPress Security Keys",
                detail: "\(weakSalts.count) of \(saltKeys.count) wp-config security keys are missing, default, or too short (\(weakSalts.joined(separator: ", ")))",
                filePath: configPath,
                sha256: nil,
                processID: nil,
                evidence: weakSalts,
                recommendedAction: .investigate,
                timestamp: Date()
            ))
        }
        
        if regexCapture("define\\(\\s*'WP_DEBUG'\\s*,\\s*(true|false)", in: config) == "true" {
            findings.append(ScanFinding(
                scannerID: id,
                severity: .low,
                category: .wordpressIssue,
                title: "WordPress Debug Mode Enabled",
                detail: "WP_DEBUG is true in wp-config.php; debug output can leak paths and errors in production",
                filePath: configPath,
                sha256: nil,
                processID: nil,
                evidence: ["WP_DEBUG = true"],
                recommendedAction: .investigate,
                timestamp: Date()
            ))
        }
        
        return findings
    }
    
    // MARK: - Helpers
    
    private func wpVersion(_ install: String) -> String? {
        let versionPath = (install as NSString).appendingPathComponent("wp-includes/version.php")
        guard let content = try? String(contentsOfFile: versionPath, encoding: .utf8) else { return nil }
        return regexCapture(#"\$wp_version\s*=\s*'([^']+)'"#, in: content)
    }
    
    /// Extract the string value of a wp-config define('KEY', 'value').
    private func configValue(_ config: String, define key: String) -> String? {
        regexCapture("define\\(\\s*'" + key + "'\\s*,\\s*'([^']*)'", in: config)
    }
    
    private func regexCapture(_ pattern: String, in content: String) -> String? {
        guard let regex = try? NSRegularExpression(pattern: pattern) else { return nil }
        let range = NSRange(content.startIndex..., in: content)
        guard let match = regex.firstMatch(in: content, range: range),
              match.numberOfRanges > 1,
              let captured = Range(match.range(at: 1), in: content) else { return nil }
        return String(content[captured])
    }
    
    private func suspiciousIndicators(in content: String) -> [String] {
        var indicators: [String] = []
        let dangerous = ["eval(", "base64_decode(", "gzinflate(", "shell_exec(", "system(", "passthru(", "proc_open(", "popen(", "assert("]
        for fn in dangerous where content.contains(fn) {
            indicators.append("\(fn) function call")
        }
        let base64Pattern = "[A-Za-z0-9+/]{80,}={0,2}"
        if let regex = try? NSRegularExpression(pattern: base64Pattern),
           regex.firstMatch(in: content, range: NSRange(location: 0, length: content.utf16.count)) != nil {
            indicators.append("Large base64 block")
        }
        return indicators
    }
    
    /// Recursively collect .php files under a directory (depth <= 4, capped).
    private func phpFiles(in root: String, maxFiles: Int) -> [String] {
        var results: [String] = []
        collectPhpFiles(root, depth: 0, maxFiles: maxFiles, into: &results)
        return results
    }
    
    private func collectPhpFiles(_ dir: String, depth: Int, maxFiles: Int, into results: inout [String]) {
        guard results.count < maxFiles, depth <= 4 else { return }
        let fm = FileManager.default
        guard let contents = try? fm.contentsOfDirectory(atPath: dir) else { return }
        let skipDirs: Set<String> = [".git", "node_modules"]
        for item in contents {
            if results.count >= maxFiles { return }
            guard !item.hasPrefix(".") else { continue }
            let path = (dir as NSString).appendingPathComponent(item)
            var isDir: ObjCBool = false
            guard fm.fileExists(atPath: path, isDirectory: &isDir) else { continue }
            if isDir.boolValue {
                if skipDirs.contains(item) { continue }
                collectPhpFiles(path, depth: depth + 1, maxFiles: maxFiles, into: &results)
            } else if item.hasSuffix(".php") {
                results.append(path)
            }
        }
    }
    
    private func sha256OfFile(_ path: String) throws -> String? {
        let fileURL = URL(filePath: path)
        let data = try Data(contentsOf: fileURL)
        let digest = SHA256.hash(data: data)
        return digest.map { String(format: "%02x", $0) }.joined()
    }
}
