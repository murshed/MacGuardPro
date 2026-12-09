import CryptoKit
import Foundation

public struct DockerScanner: SecurityScanner {
    public init() {}
    public var id: String { "DockerScanner" }
    public var displayName: String { "Docker Scanner" }
    
    public func scan(context: ScanContext) async throws -> [ScanFinding] {
        var findings: [ScanFinding] = []
        
        // Check if Docker is available
        let dockerInfo = runCommand("/usr/bin/which", "docker")
        if dockerInfo.isEmpty {
            return findings
        }
        
        // List running containers
        let containersOutput = runCommand("docker", "ps")
        if !containersOutput.isEmpty {
            findings.append(ScanFinding(
                scannerID: id,
                severity: .info,
                category: .informational,
                title: "Docker Containers Found",
                detail: "Found running Docker containers",
                filePath: nil,
                sha256: nil,
                processID: nil,
                evidence: ["Docker is running"],
                recommendedAction: .monitor,
                timestamp: Date()
            ))
        }
        
        // Scan docker-compose files
        let composePaths = findDockerComposeFiles()
        for composePath in composePaths {
            do {
                let data = try Data(contentsOf: URL(filePath: composePath))
                let content = String(data: data, encoding: .utf8) ?? ""
                
                var credentialMatches: [String] = []
                
                // Check for hardcoded credentials
                if hasPattern(content, pattern: "password\\s*:\\s*['\"]?[A-Za-z0-9]{4,}['\"]?") {
                    credentialMatches.append("Hardcoded password")
                }
                if hasPattern(content, pattern: "secret\\s*:\\s*['\"]?[A-Za-z0-9]{4,}['\"]?") {
                    credentialMatches.append("Hardcoded secret")
                }
                if hasPattern(content, pattern: "API_KEY\\s*:\\s*['\"]?[A-Za-z0-9+/=]{20,}['\"]?") {
                    credentialMatches.append("Hardcoded API key")
                }
                
                if !credentialMatches.isEmpty {
                    let finding = ScanFinding(
                        scannerID: id,
                        severity: .medium,
                        category: .exposedCredential,
                        title: "Hardcoded Credentials in Docker Compose",
                        detail: "Docker Compose file contains \(credentialMatches.joined(separator: ", "))",
                        filePath: composePath,
                        sha256: try? sha256OfFile(composePath),
                        processID: nil,
                        evidence: credentialMatches,
                        recommendedAction: .rotateCredential,
                        timestamp: Date()
                    )
                    findings.append(finding)
                }
                
                // Check for privileged mode
                if content.contains("privileged: true") {
                    let finding = ScanFinding(
                        scannerID: id,
                        severity: .medium,
                        category: .misconfiguration,
                        title: "Privileged Container Mode",
                        detail: "Docker Compose file runs containers in privileged mode",
                        filePath: composePath,
                        sha256: try? sha256OfFile(composePath),
                        processID: nil,
                        evidence: ["privileged: true"],
                        recommendedAction: .investigate,
                        timestamp: Date()
                    )
                    findings.append(finding)
                }
                
            } catch {
                // Skip unreadable
            }
        }
        
        return findings
    }
    
    private func findDockerComposeFiles() -> [String] {
        var paths: [String] = []
        
        let locations = [
            NSHomeDirectory() + "/projects",
            NSHomeDirectory() + "/code",
            NSHomeDirectory() + "/Sites",
            NSHomeDirectory() + "/Applications",
        ]
        
        for location in locations {
            if FileManager.default.fileExists(atPath: location) {
                do {
                    let contents = try FileManager.default.contentsOfDirectory(atPath: location)
                    
                    for item in contents {
                        if item == "docker-compose.yml" || item.hasPrefix("docker-compose.") {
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
    
    private func hasPattern(_ content: String, pattern: String) -> Bool {
        if let regex = try? NSRegularExpression(pattern: pattern, options: .caseInsensitive) {
            return regex.firstMatch(in: content, range: NSRange(location: 0, length: content.utf16.count)) != nil
        }
        return false
    }
    
    private func runCommand(_ args: String...) -> String {
        let process = Process()
        process.executableURL = URL(filePath: "/usr/bin/which")
        process.arguments = [args[0]]
        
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