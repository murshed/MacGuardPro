import Foundation
import CryptoKit

public struct SecurityAuditor: SecurityScanner {
    public init() {}
    public var id: String { "SecurityAuditor" }
    public var displayName: String { "macOS Security Auditor" }
    
    public func scan(context: ScanContext) async throws -> [ScanFinding] {
        var findings: [ScanFinding] = []
        
        // Check SIP status
        let sipEnabled = checkSIPStatus()
        if sipEnabled {
            findings.append(ScanFinding(
                scannerID: id,
                severity: .info,
                category: .misconfiguration,
                title: "SIP Enabled ✓",
                detail: "System Integrity Protection is enabled",
                filePath: nil,
                sha256: nil,
                processID: nil,
                evidence: ["SIP status: enabled"],
                recommendedAction: .ignore,
                timestamp: Date()
            ))
        } else {
            findings.append(ScanFinding(
                scannerID: id,
                severity: .high,
                category: .misconfiguration,
                title: "SIP Disabled",
                detail: "System Integrity Protection is disabled - this is a security risk",
                filePath: nil,
                sha256: nil,
                processID: nil,
                evidence: ["SIP status: disabled"],
                recommendedAction: .investigate,
                timestamp: Date()
            ))
        }
        
        // Check FileVault status
        let fileVaultEnabled = checkFileVaultStatus()
        if fileVaultEnabled {
            findings.append(ScanFinding(
                scannerID: id,
                severity: .info,
                category: .misconfiguration,
                title: "FileVault Enabled ✓",
                detail: "Disk encryption is enabled",
                filePath: nil,
                sha256: nil,
                processID: nil,
                evidence: ["FileVault status: enabled"],
                recommendedAction: .ignore,
                timestamp: Date()
            ))
        } else {
            findings.append(ScanFinding(
                scannerID: id,
                severity: .high,
                category: .misconfiguration,
                title: "FileVault Disabled",
                detail: "Disk encryption is not enabled - data at risk if device is stolen",
                filePath: nil,
                sha256: nil,
                processID: nil,
                evidence: ["FileVault status: disabled"],
                recommendedAction: .investigate,
                timestamp: Date()
            ))
        }
        
        // Check Gatekeeper status
        let gatekeeperEnabled = checkGatekeeperStatus()
        if gatekeeperEnabled {
            findings.append(ScanFinding(
                scannerID: id,
                severity: .info,
                category: .misconfiguration,
                title: "Gatekeeper Enabled ✓",
                detail: "App notarization verification is enabled",
                filePath: nil,
                sha256: nil,
                processID: nil,
                evidence: ["Gatekeeper status: enabled"],
                recommendedAction: .ignore,
                timestamp: Date()
            ))
        } else {
            findings.append(ScanFinding(
                scannerID: id,
                severity: .medium,
                category: .misconfiguration,
                title: "Gatekeeper Disabled",
                detail: "App verification is disabled - unnotarized apps can run",
                filePath: nil,
                sha256: nil,
                processID: nil,
                evidence: ["Gatekeeper status: disabled"],
                recommendedAction: .investigate,
                timestamp: Date()
            ))
        }
        
        // Check Firewall status
        let firewallEnabled = checkFirewallStatus()
        if firewallEnabled {
            findings.append(ScanFinding(
                scannerID: id,
                severity: .info,
                category: .misconfiguration,
                title: "Firewall Enabled ✓",
                detail: "macOS application firewall is active",
                filePath: nil,
                sha256: nil,
                processID: nil,
                evidence: ["Firewall status: enabled"],
                recommendedAction: .ignore,
                timestamp: Date()
            ))
        } else {
            findings.append(ScanFinding(
                scannerID: id,
                severity: .medium,
                category: .misconfiguration,
                title: "Firewall Disabled",
                detail: "Application firewall is not enabled",
                filePath: nil,
                sha256: nil,
                processID: nil,
                evidence: ["Firewall status: disabled"],
                recommendedAction: .investigate,
                timestamp: Date()
            ))
        }
        
        // Check Automatic Updates
        let updatesEnabled = checkAutoUpdatesStatus()
        if updatesEnabled {
            findings.append(ScanFinding(
                scannerID: id,
                severity: .info,
                category: .misconfiguration,
                title: "Auto Updates Enabled ✓",
                detail: "macOS automatic updates are enabled",
                filePath: nil,
                sha256: nil,
                processID: nil,
                evidence: ["Auto updates: enabled"],
                recommendedAction: .ignore,
                timestamp: Date()
            ))
        } else {
            findings.append(ScanFinding(
                scannerID: id,
                severity: .medium,
                category: .misconfiguration,
                title: "Auto Updates Disabled",
                detail: "macOS automatic updates are disabled - may miss security patches",
                filePath: nil,
                sha256: nil,
                processID: nil,
                evidence: ["Auto updates: disabled"],
                recommendedAction: .investigate,
                timestamp: Date()
            ))
        }
        
        return findings
    }
    
    private func checkSIPStatus() -> Bool {
        let process = Process()
        process.executableURL = URL(filePath: "/usr/bin/csrutil")
        process.arguments = ["status"]
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = pipe
        var data = Data()
        if (try? process.run()) != nil {
            data = pipe.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
        }
        let output = String(data: data, encoding: .utf8) ?? ""
        return output.contains("enabled")
    }
    
    private func checkFileVaultStatus() -> Bool {
        let process = Process()
        process.executableURL = URL(filePath: "/usr/bin/fdesetup")
        process.arguments = ["status"]
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = pipe
        var data = Data()
        if (try? process.run()) != nil {
            data = pipe.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
        }
        let output = String(data: data, encoding: .utf8) ?? ""
        return output.contains("On")
    }
    
    private func checkGatekeeperStatus() -> Bool {
        let process = Process()
        process.executableURL = URL(filePath: "/usr/sbin/spctl")
        process.arguments = ["--status"]
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = pipe
        var data = Data()
        if (try? process.run()) != nil {
            data = pipe.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
        }
        let output = String(data: data, encoding: .utf8) ?? ""
        return output.contains("enabled") || output.contains("assessments enabled")
    }
    
    private func checkFirewallStatus() -> Bool {
        let process = Process()
        process.executableURL = URL(filePath: "/usr/libexec/ApplicationFirewall/socketfilterfw")
        process.arguments = ["--getglobalstate"]
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = pipe
        var data = Data()
        if (try? process.run()) != nil {
            data = pipe.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
        }
        let output = String(data: data, encoding: .utf8) ?? ""
        return output.contains("enabled")
    }
    
    private func checkAutoUpdatesStatus() -> Bool {
        let process = Process()
        process.executableURL = URL(filePath: "/usr/bin/defaults")
        process.arguments = ["read", "/Library/Preferences/com.apple.SoftwareUpdate", "AutomaticCheckEnabled"]
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = pipe
        var data = Data()
        if (try? process.run()) != nil {
            data = pipe.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
        }
        let output = String(data: data, encoding: .utf8) ?? ""
        return output.trimmingCharacters(in: .whitespacesAndNewlines) == "1"
    }
    
    private func runCommand(_ args: String...) -> String {
        let process = Process()
        process.executableURL = URL(filePath: "/usr/bin/which")
        process.arguments = [args[0]]
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = pipe
        var data = Data()
        if (try? process.run()) != nil {
            data = pipe.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
        }
        return String(data: data, encoding: .utf8) ?? ""
    }
    
    private func sha256OfFile(_ path: String) throws -> String? {
        let fileURL = URL(filePath: path)
        let data = try Data(contentsOf: fileURL)
        let digest = SHA256.hash(data: data)
        return digest.map { String(format: "%02x", $0) }.joined()
    }
}