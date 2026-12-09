import Foundation
import CryptoKit

public struct CodeSigningVerifier: SecurityScanner {
    public init() {}
    public var id: String { "CodeSigningVerifier" }
    public var displayName: String { "Code Signing Verifier" }
    
    public func scan(context: ScanContext) async throws -> [ScanFinding] {
        var findings: [ScanFinding] = []
        
        // Paths to verify
        var pathsToCheck: [String] = [
            "/Applications",
        ]
        
        // Add user applications
        let homeApps = (NSHomeDirectory() as NSString).appendingPathComponent("Applications")
        if FileManager.default.fileExists(atPath: homeApps) {
            pathsToCheck.append(homeApps)
        }
        
        pathsToCheck.append("/usr/local/bin")
        pathsToCheck.append("/opt/homebrew")
        
        for basePath in pathsToCheck {
            if !FileManager.default.fileExists(atPath: basePath) { continue }
            
            do {
                let contents = try FileManager.default.contentsOfDirectory(atPath: basePath)
                
                for item in contents {
                    // Only check .app bundles and executables
                    if item.hasSuffix(".app") {
                        let itemPath = (basePath as NSString).appendingPathComponent(item)
                        let bundleFindings = verifyCodeSigning(at: itemPath)
                        findings.append(contentsOf: bundleFindings)
                    }
                }
            } catch {
                // Skip unreadable directories
            }
        }
        
        return findings
    }
    
    private func verifyCodeSigning(at path: String) -> [ScanFinding] {
        // Use codesign command line tool to check
        let process = Process()
        process.executableURL = URL(filePath: "/usr/bin/codesign")
        process.arguments = ["-dv", "--verbose=4", path]
        
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = pipe
        
        do {
            try process.run()
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            let output = String(data: data, encoding: .utf8) ?? ""
            
            if process.terminationStatus != 0 {
                // Not signed or invalid
                return [ScanFinding(
                    scannerID: id,
                    severity: .medium,
                    category: .informational,
                    title: "Unsigned Binary",
                    detail: "Binary at \(path) is not code signed or signature is invalid.",
                    filePath: path,
                    sha256: try? sha256OfFile(path),
                    processID: nil,
                    evidence: [output],
                    recommendedAction: .monitor,
                    timestamp: Date()
                )]
            }
            
            // Check if notarized (via spctl)
            let spctlProcess = Process()
            spctlProcess.executableURL = URL(filePath: "/usr/sbin/spctl")
            spctlProcess.arguments = ["--assess", "--type", "execute", path]
            
            let spctlPipe = Pipe()
            spctlProcess.standardOutput = spctlPipe
            spctlProcess.standardError = spctlPipe
            
            var spctlData = Data()
            let spctlLaunched = (try? spctlProcess.run()) != nil
            if spctlLaunched {
                spctlData = spctlPipe.fileHandleForReading.readDataToEndOfFile()
                spctlProcess.waitUntilExit()
            }
            let spctlOutput = String(data: spctlData, encoding: .utf8) ?? ""
            
            if spctlLaunched && spctlProcess.terminationStatus == 0 {
                return [ScanFinding(
                    scannerID: id,
                    severity: .info,
                    category: .informational,
                    title: "Signed and Notarized ✓",
                    detail: "Binary at \(path) is code signed and notarized by Apple.",
                    filePath: path,
                    sha256: try? sha256OfFile(path),
                    processID: nil,
                    evidence: [output],
                    recommendedAction: .ignore,
                    timestamp: Date()
                )]
            } else {
                return [ScanFinding(
                    scannerID: id,
                    severity: .low,
                    category: .informational,
                    title: "Signed but Not Notarized",
                    detail: "Binary at \(path) is code signed but not notarized by Apple.",
                    filePath: path,
                    sha256: try? sha256OfFile(path),
                    processID: nil,
                    evidence: [spctlOutput],
                    recommendedAction: .monitor,
                    timestamp: Date()
                )]
            }
        } catch {
            return [ScanFinding(
                scannerID: id,
                severity: .low,
                category: .informational,
                title: "Verification Error",
                detail: "Could not verify code signature at \(path): \(error.localizedDescription)",
                filePath: path,
                sha256: nil,
                processID: nil,
                evidence: [error.localizedDescription],
                recommendedAction: .ignore,
                timestamp: Date()
            )]
        }
    }
    
    private func sha256OfFile(_ path: String) throws -> String? {
        let fileURL = URL(filePath: path)
        let data = try Data(contentsOf: fileURL)
        let digest = SHA256.hash(data: data)
        return digest.map { String(format: "%02x", $0) }.joined()
    }
}