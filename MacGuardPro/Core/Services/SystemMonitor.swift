import Foundation
#if canImport(IOKit)
import IOKit
import IOKit.ps
#endif

/// Live system snapshot for the Monitor tab and menu-bar popover.
public struct SystemSnapshot: Sendable {
    public let cpuPercent: Double
    public let memoryPercent: Double            // used / total
    public let memoryPressure: String           // Normal / Warn / Critical (Mach VMCopy)
    public let usedMemoryBytes: Int64
    public let totalMemoryBytes: Int64
    public let freeDiskBytes: Int64
    public let totalDiskBytes: Int64
    public let batteryPercent: Int?             // nil on desktops
    public let batteryCharging: Bool?
    public let topProcesses: [ProcessLoad]
    public let timestamp: Date

    public init(cpuPercent: Double, memoryPercent: Double, memoryPressure: String,
                usedMemoryBytes: Int64, totalMemoryBytes: Int64,
                freeDiskBytes: Int64, totalDiskBytes: Int64,
                batteryPercent: Int?, batteryCharging: Bool?,
                topProcesses: [ProcessLoad], timestamp: Date) {
        self.cpuPercent = cpuPercent
        self.memoryPercent = memoryPercent
        self.memoryPressure = memoryPressure
        self.usedMemoryBytes = usedMemoryBytes
        self.totalMemoryBytes = totalMemoryBytes
        self.freeDiskBytes = freeDiskBytes
        self.totalDiskBytes = totalDiskBytes
        self.batteryPercent = batteryPercent
        self.batteryCharging = batteryCharging
        self.topProcesses = topProcesses
        self.timestamp = timestamp
    }
}

public struct ProcessLoad: Identifiable, Sendable, Hashable {
    public var id: String { "\(pid)-\(name)" }
    public let pid: Int32
    public let name: String
    public let cpuPercent: Double
    public let memoryBytes: Int64
    public init(pid: Int32, name: String, cpuPercent: Double, memoryBytes: Int64) {
        self.pid = pid
        self.name = name
        self.cpuPercent = cpuPercent
        self.memoryBytes = memoryBytes
    }
}

public enum SystemMonitor {
    /// Application Support folders that always belong to the system and
    /// must never be flagged as leftover app data.
    public static let knownSupportDirs: Set<String> = [
        "mobile documents", "icloud", "apple", "com.apple.sharedfilelist",
        "addressbook", "iphoto", "photos", "itunes", "spotlight", "syncservices",
        "microsoft", "google", "mozilla", "firefox", "chromium", "brave",
        "docker", "code", "cursor", "spotify", "slack", "zoom",
    ]

    public static func snapshot() -> SystemSnapshot {
        let cpu = cpuPercent()
        let (used, total, pressure) = memoryStats()
        let disk = diskStats()
        let battery = batteryStats()
        return SystemSnapshot(
            cpuPercent: cpu,
            memoryPercent: total > 0 ? Double(used) / Double(total) * 100 : 0,
            memoryPressure: pressure,
            usedMemoryBytes: used,
            totalMemoryBytes: total,
            freeDiskBytes: disk.free,
            totalDiskBytes: disk.total,
            batteryPercent: battery.percent,
            batteryCharging: battery.charging,
            topProcesses: topProcesses(limit: 8),
            timestamp: Date()
        )
    }

    // MARK: CPU via host_statistics (mach load average fallback)
    static func cpuPercent() -> Double {
        // Simple, dependency-free approximation: 1-min load average
        // normalised by core count. Good enough for a menu-bar glance.
        let load = ProcessInfo.processInfo.systemUptime // placeholder to keep API stable
        _ = load
        var info = host_load_info()
        var count = mach_msg_type_number_t(MemoryLayout<host_load_info>.size / MemoryLayout<integer_t>.size)
        let result = withUnsafeMutablePointer(to: &info) { ptr in
            ptr.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                host_statistics(mach_host_self(), HOST_LOAD_INFO, $0, &count)
            }
        }
        guard result == KERN_SUCCESS else { return 0 }
        let cores = Double(max(ProcessInfo.processInfo.activeProcessorCount, 1))
        // avenrun[0] is the 1-minute load average scaled by LOAD_SCALE (65536).
        let loadAvg = Double(info.avenrun.0) / 65536.0
        return min(100, loadAvg / cores * 100)
    }

    static func memoryStats() -> (used: Int64, total: Int64, pressure: String) {
        var stats = vm_statistics64()
        var count = mach_msg_type_number_t(MemoryLayout<vm_statistics64>.size / MemoryLayout<integer_t>.size)
        let total = Int64(ProcessInfo.processInfo.physicalMemory)
        let result = withUnsafeMutablePointer(to: &stats) { ptr in
            ptr.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                host_statistics64(mach_host_self(), HOST_VM_INFO64, $0, &count)
            }
        }
        guard result == KERN_SUCCESS else { return (0, total, "Unknown") }
        let pageSize = Int64(vm_kernel_page_size)
        let active = Int64(stats.active_count) * pageSize
        let inactive = Int64(stats.inactive_count) * pageSize
        let speculative = Int64(stats.speculative_count) * pageSize
        let wired = Int64(stats.wire_count) * pageSize
        let compressed = Int64(stats.compressor_page_count) * pageSize
        let used = active + wired + compressed
        _ = inactive; _ = speculative
        let pressure: String
        switch Double(used) / Double(max(total, 1)) {
        case ..<0.6: pressure = "Normal"
        case ..<0.85: pressure = "Warn"
        default: pressure = "Critical"
        }
        return (used, total, pressure)
    }

    static func diskStats() -> (free: Int64, total: Int64) {
        let attrs = try? FileManager.default.attributesOfFileSystem(forPath: NSHomeDirectory())
        let free = Int64((attrs?[.systemFreeSize] as? NSNumber)?.int64Value ?? 0)
        let total = Int64((attrs?[.systemSize] as? NSNumber)?.int64Value ?? 0)
        return (free, total)
    }

    static func batteryStats() -> (percent: Int?, charging: Bool?) {
        #if canImport(IOKit)
        guard let blob = IOPSCopyPowerSourcesInfo()?.takeRetainedValue(),
              let sources = IOPSCopyPowerSourcesList(blob)?.takeRetainedValue() as? [CFTypeRef],
              !sources.isEmpty else { return (nil, nil) }
        for source in sources {
            guard let desc = IOPSGetPowerSourceDescription(blob, source)?.takeUnretainedValue() as? [String: Any] else { continue }
            let current = (desc[kIOPSCurrentCapacityKey as String] as? NSNumber)?.intValue ?? 0
            let maxCap = (desc[kIOPSMaxCapacityKey as String] as? NSNumber)?.intValue ?? 100
            let charging = (desc[kIOPSPowerSourceStateKey as String] as? String) == kIOPSACPowerValue
            let percent = maxCap > 0 ? Int(round(Double(current) / Double(maxCap) * 100)) : current
            return (percent, charging)
        }
        return (nil, nil)
        #else
        return (nil, nil)
        #endif
    }

    /// Top CPU processes via /bin/ps (absolute path; drain-then-wait).
    public static func topProcesses(limit: Int = 8) -> [ProcessLoad] {
        let process = Process()
        process.executableURL = URL(filePath: "/bin/ps")
        process.arguments = ["-arcwwwxo", "pid,%cpu,rss,comm"]
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = Pipe()
        do {
            try process.run()
        } catch {
            return []
        }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        guard let text = String(data: data, encoding: .utf8) else { return [] }
        var loads: [ProcessLoad] = []
        for line in text.split(separator: "\n") where !line.hasPrefix("PID") {
            let parts = line.split(separator: " ", maxSplits: 3)
            guard parts.count == 4,
                  let pid = Int32(parts[0]),
                  let cpu = Double(parts[1]),
                  let rssKB = Int64(parts[2]) else { continue }
            loads.append(ProcessLoad(pid: pid, name: String(parts[3]), cpuPercent: cpu, memoryBytes: rssKB * 1024))
        }
        return Array(loads.prefix(limit))
    }
}
