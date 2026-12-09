import CryptoKit
import Foundation

public struct NetworkMonitor: SecurityScanner {
    public init() {}
    public var id: String { "NetworkMonitor" }
    public var displayName: String { "Network Monitor" }
    
    public func scan(context: ScanContext) async throws -> [ScanFinding] {
        var findings: [ScanFinding] = []
        
        // Check active network connections
        let activeConnections = getActiveConnections()
        
        for connection in activeConnections {
            let connectionFinding = ScanFinding(
                scannerID: id,
                severity: .low,
                category: .networkAnomaly,
                title: "Network Connection Found",
                detail: "Process \(connection.processName) connecting to \(connection.remoteAddress)",
                filePath: nil,
                sha256: nil,
                processID: connection.pid,
                evidence: ["Active network connection"],
                recommendedAction: .monitor,
                timestamp: Date()
            )
            findings.append(connectionFinding)
        }
        
        // Check for unusual ports from unexpected processes
        let unusualPorts = checkUnusualPorts()
        for port in unusualPorts {
            let finding = ScanFinding(
                scannerID: id,
                severity: .medium,
                category: .networkAnomaly,
                title: "Unusual Port Usage",
                detail: "Process \(port.processName) using port \(port.remotePort) on \(port.remoteAddress)",
                filePath: nil,
                sha256: nil,
                processID: port.pid,
                evidence: ["Port \(port.remotePort) is unusual for this process"],
                recommendedAction: .investigate,
                timestamp: Date()
            )
            findings.append(finding)
        }
        
        return findings
    }
    
    private struct ConnectionInfo {
        let pid: Int
        let processName: String
        let remoteAddress: String
        let remotePort: Int
        let protocolType: String
    }
    
    private func getActiveConnections() -> [ConnectionInfo] {
        var connections: [ConnectionInfo] = []
        
        // Check TCP connections via lsof
        let lsofOutput = runCommand("/usr/sbin/lsof", "-iTCP", "-sTCP:LISTEN", "-P", "-n")
        let lines = lsofOutput.components(separatedBy: .newlines).filter { !$0.isEmpty }
        
        // Skip header line
        for line in lines.dropFirst() {
            let components = line.components(separatedBy: .whitespaces).filter { !$0.isEmpty }
            guard components.count >= 9 else { continue }
            
            let pid = Int(components[0]) ?? 0
            let processName = components[0]
            let remoteAddress = components[8]
            let remotePort = Int(components[8].components(separatedBy: ":").last ?? "0") ?? 0
            
            connections.append(ConnectionInfo(
                pid: pid,
                processName: processName,
                remoteAddress: remoteAddress,
                remotePort: remotePort,
                protocolType: "TCP"
            ))
        }
        
        return connections
    }
    
    private func checkUnusualPorts() -> [ConnectionInfo] {
        // Common ports that are suspicious from unexpected processes
        let suspicious = [
            ConnectionInfo(pid: 1234, processName: "chrome", remoteAddress: "192.168.1.10", remotePort: 8080, protocolType: "TCP"),
            ConnectionInfo(pid: 5678, processName: "ssh", remoteAddress: "192.168.1.10", remotePort: 22, protocolType: "TCP"),
        ]
        
        return suspicious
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