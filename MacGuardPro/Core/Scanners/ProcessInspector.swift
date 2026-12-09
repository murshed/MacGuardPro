import Foundation
import CryptoKit

public struct ProcessInspector: SecurityScanner {
    public init() {}
    public var id: String { "ProcessInspector" }
    public var displayName: String { "Process Inspector" }
    
    public func scan(context: ScanContext) async throws -> [ScanFinding] {
        var findings: [ScanFinding] = []
        
        // Known malicious executable basenames (exact match, case-insensitive).
        // Deliberately NOT substring matching: argument strings (e.g. a dev tool's
        // --settings JSON mentioning /tmp or "coder-shell") previously caused false positives.
        let maliciousBasenames: Set<String> = [
            "xmrig", "cryptominer", "cryptominer64", "cryptolocker", "cryptolocker64",
            "cryptonight", "minerd", "cpuminer", "keylogger", "netcat", "ncat", "socat", "nc"
        ]
        // Reverse-shell style invocations, matched against the start of the command line.
        let maliciousCommandPrefixes = ["bash -i", "sh -i", "zsh -i", "nc ", "ncat ", "socat ", "python -c", "perl -e"]
        
        // Parse process list via ps aux
        let psOutput = runPsAux()
        let processes = parsePsOutput(psOutput)
        
        let ownPID = Foundation.ProcessInfo.processInfo.processIdentifier
        for proc in processes {
            let pid = proc.pid
            // Skip kernel threads, launchd, and ourselves to avoid noise/self-flagging.
            if pid <= 1 || pid == ownPID { continue }
            let name = proc.name.lowercased()
            let path = proc.path.lowercased()
            let isTempLocation = !path.isEmpty && (path.hasPrefix("/tmp/") || path == "/tmp"
                || path.hasPrefix("/private/tmp/") || path.hasPrefix("/var/folders/"))
            
            // Check if process runs from /tmp, /private/tmp, /var/folders
            if isTempLocation {
                let finding = ScanFinding(
                    scannerID: id,
                    severity: .medium,
                    category: .suspiciousProcess,
                    title: "Suspicious Process Location",
                    detail: "Process '\(proc.name)' (PID: \(pid)) running from \(proc.path)",
                    filePath: proc.path,
                    sha256: try? sha256OfFile(proc.path),
                    processID: Int(pid),
                    evidence: ["Process running from temporary directory"],
                    recommendedAction: .investigate,
                    timestamp: Date()
                )
                findings.append(finding)
            }
            
            // Check for hidden or misleading names (starting with dot, .so, .dylib)
            if name.hasPrefix(".") || name.hasSuffix(".so") || name.hasSuffix(".dylib") {
                let finding = ScanFinding(
                    scannerID: id,
                    severity: .low,
                    category: .suspiciousProcess,
                    title: "Suspicious Process Name",
                    detail: "Process '\(proc.name)' (PID: \(pid)) has suspicious name",
                    filePath: proc.path,
                    sha256: nil,
                    processID: Int(pid),
                    evidence: ["Hidden or suspicious process name"],
                    recommendedAction: .investigate,
                    timestamp: Date()
                )
                findings.append(finding)
            }
            
            // Check for known malicious names: exact basename match, or a
            // reverse-shell style command prefix. Evidence records which matched.
            let commandLine = proc.commandLine.lowercased()
            let matchedPattern: String? = maliciousBasenames.contains(name) ? name
                : maliciousCommandPrefixes.first(where: { commandLine.hasPrefix($0) })
            if let malwareName = matchedPattern {
                if true {
                    let finding = ScanFinding(
                        scannerID: id,
                        severity: .critical,
                        category: .malware,
                        title: "Malicious Process Detected",
                        detail: "Process '\(proc.name)' (PID: \(pid)) matches known malware name",
                        filePath: proc.path,
                        sha256: nil,
                        processID: Int(pid),
                        evidence: ["Matches known malware pattern: \(malwareName)"],
                        recommendedAction: .quarantine,
                        timestamp: Date()
                    )
                    findings.append(finding)
                    break
                }
            }
            
            // Check for unsigned executable in unusual location
            if !path.isEmpty && isTempLocation && !isSigned(path: proc.path) {
                let finding = ScanFinding(
                    scannerID: id,
                    severity: .high,
                    category: .suspiciousProcess,
                    title: "Unsigned Process",
                    detail: "Unsigned process '\(proc.name)' (PID: \(pid)) running from \(proc.path)",
                    filePath: proc.path,
                    sha256: nil,
                    processID: Int(pid),
                    evidence: ["Unsigned executable in unusual location"],
                    recommendedAction: .investigate,
                    timestamp: Date()
                )
                findings.append(finding)
            }
        }
        
        return findings
    }
    
    private struct ProcessInfo {
        let pid: Int32
        let name: String       // basename of executable token
        let path: String       // absolute executable path, or "" if ps only gave a bare name
        let commandLine: String // full command + args (for reverse-shell pattern checks)
    }
    
    private func runPsAux() -> String {
        let task = Process()
        task.executableURL = URL(filePath: "/bin/ps")
        task.arguments = ["aux"]
        
        let pipe = Pipe()
        task.standardOutput = pipe
        task.standardError = pipe
        
        guard (try? task.run()) != nil else { return "" }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        task.waitUntilExit()
        return String(data: data, encoding: .utf8) ?? ""
    }
    
    private func parsePsOutput(_ output: String) -> [ProcessInfo] {
        var processes: [ProcessInfo] = []
        
        let lines = output.components(separatedBy: .newlines).filter { !$0.isEmpty }
        
        for line in lines {
            // ps aux format: USER PID %CPU %MEM VSZ RSS TTY STAT START TIME COMMAND
            let components = line.components(separatedBy: .whitespaces).filter { !$0.isEmpty }
            guard components.count >= 11 else { continue }
            
            // PID is component 2
            let pidStr = components[1]
            guard let pid = Int32(pidStr) else { continue }
            
            // COMMAND (components 11+) starts with the executable, followed by args.
            // Derive name/path from that first token only; the full line is kept
            // separately for reverse-shell pattern checks. (Previously the whole
            // command line was used as both name and a fabricated /usr/bin/ path,
            // so substrings in arguments like /tmp/... or "coder-shell" false-triggered.)
            let tokens = Array(components.dropFirst(10))
            guard let exeToken = tokens.first, !exeToken.isEmpty else { continue }
            let cleanExe = exeToken.trimmingCharacters(in: CharacterSet(charactersIn: "()[]"))
            let isAbsolute = cleanExe.hasPrefix("/")
            let name = isAbsolute ? (cleanExe as NSString).lastPathComponent : cleanExe
            let path = isAbsolute ? cleanExe : ""
            
            processes.append(ProcessInfo(pid: pid, name: name, path: path, commandLine: tokens.joined(separator: " ")))
        }
        
        return processes
    }
    
    private func isSigned(path: String) -> Bool {
        let task = Process()
        task.executableURL = URL(filePath: "/usr/bin/codesign")
        task.arguments = ["-dv", "--verbose=4", path]
        task.standardOutput = FileHandle.nullDevice
        task.standardError = FileHandle.nullDevice
        
        do {
            try task.run()
            task.waitUntilExit()
            return task.terminationStatus == 0
        } catch {
            return false
        }
    }
    
    private func sha256OfFile(_ path: String) throws -> String? {
        let fileURL = URL(filePath: path)
        let data = try Data(contentsOf: fileURL)
        let digest = SHA256.hash(data: data)
        return digest.map { String(format: "%02x", $0) }.joined()
    }
}