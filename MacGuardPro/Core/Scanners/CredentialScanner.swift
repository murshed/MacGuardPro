import CryptoKit
import Foundation

public struct CredentialScanner: SecurityScanner {
    public init() {}
    public var id: String { "CredentialScanner" }
    public var displayName: String { "Credential Scanner" }
    
    public func scan(context: ScanContext) async throws -> [ScanFinding] {
        var findings: [ScanFinding] = []
        
        // Search for common credential patterns in files
        let searchPatterns = [
            // AWS
            "AKIA[0-9A-Z]{16}",
            // GitHub PAT
            "ghp_[a-zA-Z0-9]{36}",
            // AWS secret access key (40 chars)
            "AKIA[0-9A-Z]{16}[A-Z0-9/+=]{40}",
            // Generic API keys
            "(?i)api[_-]?key\\s*[:=]\\s*['\"]?[A-Za-z0-9+/]{20,}['\"]?",
            // Generic secrets
            "(?i)password\\s*[:=]\\s*['\"]?[A-Za-z0-9+/=]{20,}['\"]?",
            // SSH keys (private key headers)
            "-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----",
            // API tokens
            "token\\s*[:=]\\s*['\"]?[A-Za-z0-9+/=]{20,}['\"]?\\n?",
        ]
        
        // Search files in common locations
        let searchPaths = [
            NSHomeDirectory() + "/.ssh",
            NSHomeDirectory() + "/.gnupg",
            NSHomeDirectory() + "/projects",
            NSHomeDirectory() + "/code",
            NSHomeDirectory() + "/Sites",
            NSHomeDirectory() + "/code/wordpress",
            NSHomeDirectory() + "/Sites/wordpress/wp-content/uploads",
            NSHomeDirectory() + "/Downloads",
            NSHomeDirectory() + "/Documents",
        ]
        
        for path in searchPaths {
            findings.append(contentsOf: scanDirectoryForPatterns(path, patterns: searchPatterns))
        }
        
        // Search in environment variables (read only)
        let envVars = ProcessInfo.processInfo.environment
        for (key, value) in envVars {
            // Look for credential patterns in env vars
            for pattern in searchPatterns {
                if value.range(of: pattern, options: .regularExpression) != nil {
                    let finding = ScanFinding(
                        scannerID: id,
                        severity: .high,
                        category: .exposedCredential,
                        title: "Credential Found in Environment Variable",
                        detail: "Found credential pattern in environment variable \(key)",
                        filePath: nil,
                        sha256: nil,
                        processID: nil,
                        evidence: [key, value],
                        recommendedAction: .rotateCredential,
                        timestamp: Date()
                    )
                    findings.append(finding)
                }
            }
        }
        
        return findings
    }
    
    /// Recursively collect text files under a search path (depth <= 3,
    /// capped for performance) and match credential patterns per file.
    /// Previously this passed directory paths straight to
    /// String(contentsOfFile:), which always threw — file scanning never ran.
    private func scanDirectoryForPatterns(_ root: String, patterns: [String]) -> [ScanFinding] {
        var files: [String] = []
        collectFiles(root, depth: 0, into: &files)
        var findings: [ScanFinding] = []
        for file in files {
            findings.append(contentsOf: matchPatterns(inFile: file, patterns: patterns))
        }
        return findings
    }
    
    private func collectFiles(_ root: String, depth: Int, into files: inout [String]) {
        guard files.count < 1000 else { return }
        let fm = FileManager.default
        var isDir: ObjCBool = false
        guard fm.fileExists(atPath: root, isDirectory: &isDir) else { return }
        if !isDir.boolValue {
            files.append(root)
            return
        }
        guard depth < 3, let contents = try? fm.contentsOfDirectory(atPath: root) else { return }
        let skipDirs: Set<String> = ["node_modules", ".git", "vendor", ".svn"]
        for item in contents {
            if files.count >= 1000 { return }
            let itemPath = (root as NSString).appendingPathComponent(item)
            var itemIsDir: ObjCBool = false
            guard fm.fileExists(atPath: itemPath, isDirectory: &itemIsDir) else { continue }
            if itemIsDir.boolValue {
                if skipDirs.contains(item) { continue }
                collectFiles(itemPath, depth: depth + 1, into: &files)
            } else {
                files.append(itemPath)
            }
        }
    }
    
    private func matchPatterns(inFile path: String, patterns: [String]) -> [ScanFinding] {
        var findings: [ScanFinding] = []
        let fm = FileManager.default
        // Skip large files (logs/binaries); credentials live in text configs.
        if let attrs = try? fm.attributesOfItem(atPath: path),
           let size = attrs[.size] as? NSNumber, size.intValue > 1_048_576 { return findings }
        guard let content = try? String(contentsOfFile: path, encoding: .utf8) else { return findings }
        for pattern in patterns {
            if let patternRange = content.range(of: pattern, options: .regularExpression) {
                let matched = String(content[patternRange])
                findings.append(ScanFinding(
                    scannerID: id,
                    severity: .high,
                    category: .exposedCredential,
                    title: "Credential Pattern Found",
                    detail: "Pattern matched in file: \(path)",
                    filePath: path,
                    sha256: try? sha256OfFile(path),
                    processID: nil,
                    evidence: [matched],
                    recommendedAction: .rotateCredential,
                    timestamp: Date()
                ))
            }
        }
        return findings
    }
    
    
    private func sha256OfFile(_ path: String) throws -> String? {
        let fileURL = URL(filePath: path)
        let data = try Data(contentsOf: fileURL)
        let digest = SHA256.hash(data: data)
        return digest.map { String(format: "%02x", $0) }.joined()
    }
}