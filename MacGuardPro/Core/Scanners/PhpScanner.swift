import CryptoKit
import Foundation

public struct PhpScanner: SecurityScanner {
    public init() {}
    public var id: String { "PhpScanner" }
    public var displayName: String { "PHP Scanner" }
    
    public func scan(context: ScanContext) async throws -> [ScanFinding] {
        var findings: [ScanFinding] = []
        
        let phpPaths = findPhpFiles()
        
        for path in phpPaths {
            do {
                let fileFindings = try await scanPhpFile(path, context: context)
                findings.append(contentsOf: fileFindings)
            } catch {
                findings.append(ScanFinding(
                    scannerID: id,
                    severity: .low,
                    category: .informational,
                    title: "Read Error",
                    detail: "Could not read PHP file: \(path)",
                    filePath: path,
                    sha256: nil,
                    processID: nil,
                    evidence: ["Error: \(error.localizedDescription)"],
                    recommendedAction: .ignore,
                    timestamp: Date()
                ))
            }
        }
        
        return findings
    }
    
    private func findPhpFiles() -> [String] {
        var paths: [String] = []
        
        let locations = [
            NSHomeDirectory() + "/projects",
            NSHomeDirectory() + "/code",
            NSHomeDirectory() + "/Sites",
            NSHomeDirectory() + "/Sites/wordpress",
            NSHomeDirectory() + "/Sites/wordpress/htdocs",
            NSHomeDirectory() + "/Applications",
        ]
        
        for location in locations {
            if FileManager.default.fileExists(atPath: location) {
                do {
                    let contents = try FileManager.default.contentsOfDirectory(atPath: location)
                    for item in contents {
                        if item.hasSuffix(".php") {
                            paths.append((location as NSString).appendingPathComponent(item))
                        }
                    }
                } catch {
                    // Skip unreadable
                }
            }
        }
        
        return paths
    }
    
    private func scanPhpFile(_ path: String, context: ScanContext) async throws -> [ScanFinding] {
        var findings: [ScanFinding] = []
        
        do {
            let data = try Data(contentsOf: URL(filePath: path))
            let content = String(data: data, encoding: .utf8) ?? ""
            
            var indicators: [String] = []
            
            // Check for PHP malware patterns using simple substring matching
            if content.contains("eval(") && content.contains("base64_decode(") {
                indicators.append("eval(base64_decode(...))")
            }
            if content.contains("eval(") && content.contains("gzinflate(") {
                indicators.append("eval(gzinflate(...))")
            }
            if content.contains("eval(") && content.contains("str_rot13(") {
                indicators.append("eval(str_rot13(...))")
            }
            if content.contains("eval(") && content.contains("hex2bin(") {
                indicators.append("hex2bin + eval pattern")
            }
            if content.contains("preg_replace(") && content.contains("/e") {
                indicators.append("preg_replace /e modifier")
            }
            if content.contains("GLOBALS[") && (content.contains("exec(") || content.contains("system(") || content.contains("passthru(")) {
                indicators.append("Global variable + exec pattern")
            }
            // Dangerous functions
            let dangerous = ["exec(", "system(", "passthru(", "shell_exec(", "proc_open(", "popen("]
            for funcName in dangerous {
                if content.contains(funcName) {
                    indicators.append("\(funcName) function call")
                }
            }
            
            // Base64 payload check
            let base64Pattern = "[A-Za-z0-9+/]{80,}={0,2}"
            if let regex = try? NSRegularExpression(pattern: base64Pattern) {
                if regex.firstMatch(in: content, range: NSRange(location: 0, length: content.utf16.count)) != nil {
                    indicators.append("Large base64 block")
                }
            }
            
            if indicators.count >= 2 {
                let finding = ScanFinding(
                    scannerID: id,
                    severity: .high,
                    category: .malware,
                    title: "Suspicious PHP Code",
                    detail: "File contains \(indicators.count) suspicious patterns",
                    filePath: path,
                    sha256: try? sha256OfFile(path),
                    processID: nil,
                    evidence: indicators,
                    recommendedAction: .quarantine,
                    timestamp: Date()
                )
                findings.append(finding)
            } else if indicators.count == 1 {
                let finding = ScanFinding(
                    scannerID: id,
                    severity: .low,
                    category: .informational,
                    title: "Potentially Obfuscated PHP",
                    detail: "File contains: \(indicators.first ?? "")",
                    filePath: path,
                    sha256: try? sha256OfFile(path),
                    processID: nil,
                    evidence: indicators,
                    recommendedAction: .monitor,
                    timestamp: Date()
                )
                findings.append(finding)
            }
        } catch {
            findings.append(ScanFinding(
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
        
        return findings
    }
    
    private func sha256OfFile(_ path: String) throws -> String? {
        let fileURL = URL(filePath: path)
        let data = try Data(contentsOf: fileURL)
        let digest = SHA256.hash(data: data)
        return digest.map { String(format: "%02x", $0) }.joined()
    }
}