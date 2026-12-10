import Foundation

/// One-shot maintenance actions. Each returns a human-readable result line.
public enum MaintenanceService {
    public struct Result: Sendable {
        public let action: String
        public let success: Bool
        public let detail: String
        public init(action: String, success: Bool, detail: String) {
            self.action = action
            self.success = success
            self.detail = detail
        }
    }

    /// Runs a tool with arguments, draining stdout+stderr before waiting.
    static func runTool(_ path: String, _ args: [String]) -> (status: Int32, output: String) {
        let process = Process()
        process.executableURL = URL(filePath: path)
        process.arguments = args
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = pipe
        do {
            try process.run()
        } catch {
            return (-1, "\(error)")
        }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        let text = String(data: data, encoding: .utf8) ?? ""
        return (process.terminationStatus, text.trimmingCharacters(in: .whitespacesAndNewlines))
    }

    /// Empties a trash directory permanently (the one destructive action; UI confirms).
    /// Defaults to the user's ~/.Trash; the parameter exists so tests can
    /// exercise it on a fixture directory instead of the real Trash.
    public static func emptyTrash(trashDir: String = NSHomeDirectory() + "/.Trash") -> Result {
        var freed: Int64 = 0
        var removed = 0
        var failed = 0
        if let names = try? FileManager.default.contentsOfDirectory(atPath: trashDir) {
            for name in names {
                let path = (trashDir as NSString).appendingPathComponent(name)
                let size = FileSizeHelper.size(atPath: path)
                do {
                    try FileManager.default.removeItem(atPath: path)
                    removed += 1
                    freed += size
                } catch {
                    failed += 1
                }
            }
        }
        var detail: String
        if removed == 0 && failed == 0 {
            detail = "Trash is already empty — nothing to remove"
        } else if removed == 0 {
            detail = "Nothing could be removed (\(failed) item(s) locked or in use)"
        } else {
            detail = "Removed \(removed) item(s), freed \(FileSizeHelper.formatted(freed))"
        }
        if failed > 0 { detail += " (\(failed) item(s) could not be removed — may be locked or in use)" }
        return Result(action: "Empty Trash", success: failed == 0, detail: detail)
    }

    /// Flushes the DNS cache (needs no password for dscacheutil; killing
    /// mDNSResponder may require admin and is attempted best-effort).
    public static func flushDNSCache() -> Result {
        let r1 = runTool("/usr/bin/dscacheutil", ["-flushcache"])
        let r2 = runTool("/usr/bin/killall", ["-HUP", "mDNSResponder"])
        let ok = r1.status == 0
        return Result(action: "Flush DNS Cache", success: ok,
                      detail: ok ? "DNS cache flushed (mDNSResponder signalled: status \(r2.status))"
                                 : "dscacheutil failed: \(r1.output.prefix(200))")
    }

    /// Verifies (and reports) volume permissions on the boot volume.
    /// Modern macOS seals system files with SIP, so this is a report-only
    /// check plus a diskutil verifyvolume sweep of the user volume.
    public static func checkDiskPermissions() -> Result {
        let r = runTool("/usr/sbin/diskutil", ["verifyVolume", "/"])
        let ok = r.status == 0
        return Result(action: "Verify Disk Permissions", success: ok,
                      detail: ok ? "Boot volume verified OK (system files are SIP-sealed on modern macOS)"
                                 : "diskutil reported issues: \(r.output.prefix(300))")
    }

    /// Frees inactive RAM the way Activity Monitor's Purge does (sync+purge).
    public static func freeMemory() -> Result {
        let before = SystemMonitor.memoryStats()
        let r = runTool("/usr/bin/purge", [])
        _ = runTool("/bin/sync", [])
        let after = SystemMonitor.memoryStats()
        let freed = max(before.used - after.used, 0)
        return Result(action: "Free Memory (purge)", success: r.status == 0,
                      detail: r.status == 0
                        ? "Purged inactive memory — about \(FileSizeHelper.formatted(freed)) reclaimed (purge status \(r.status))"
                        : "purge needs root on this macOS version (status \(r.status)): \(r.output.prefix(200))")
    }

    /// Runs every maintenance action and collects the results.
    public static func runAll() async -> [Result] {
        await Task.detached(priority: .utility) {
            [emptyTrash(), flushDNSCache(), checkDiskPermissions(), freeMemory()]
        }.value
    }
}
