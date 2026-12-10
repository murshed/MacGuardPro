import Foundation

/// Summary of one Smart Care run: malware + cleanup + duplicates +
/// performance + updates, in a single flow.
public struct SmartCareReport: Sendable {
    public let startedAt: Date
    public let malwareFindings: Int
    public let criticalHighFindings: Int
    public let cleanupItemCount: Int
    public let cleanupBytes: Int64
    public let duplicateGroups: Int
    public let duplicateBytes: Int64
    public let startupItemCount: Int
    public let loadedStartupCount: Int
    public let availableUpdates: Int
    public let memoryPercent: Double
    public let diskFreeBytes: Int64
    public let diskTotalBytes: Int64
    public let browserCacheBytes: Int64

    public var totalReclaimableBytes: Int64 { cleanupBytes + duplicateBytes + browserCacheBytes }
    public var healthScore: Int {
        var score = 100
        score -= min(criticalHighFindings * 8, 40)
        score -= min(malwareFindings, 20)
        if memoryPercent > 90 { score -= 10 }
        else if memoryPercent > 75 { score -= 5 }
        if cleanupBytes > 1_000_000_000 { score -= 10 }
        else if cleanupBytes > 100_000_000 { score -= 5 }
        if diskTotalBytes > 0, Double(diskFreeBytes) / Double(diskTotalBytes) < 0.1 { score -= 10 }
        return max(score, 0)
    }
    public var healthLabel: String {
        switch healthScore {
        case 90...: return "Excellent"
        case 70..<90: return "Good"
        case 40..<70: return "Needs attention"
        default: return "Critical"
        }
    }
    public init(startedAt: Date, malwareFindings: Int, criticalHighFindings: Int,
                cleanupItemCount: Int, cleanupBytes: Int64,
                duplicateGroups: Int, duplicateBytes: Int64,
                startupItemCount: Int, loadedStartupCount: Int,
                availableUpdates: Int, memoryPercent: Double,
                diskFreeBytes: Int64, diskTotalBytes: Int64, browserCacheBytes: Int64) {
        self.startedAt = startedAt
        self.malwareFindings = malwareFindings
        self.criticalHighFindings = criticalHighFindings
        self.cleanupItemCount = cleanupItemCount
        self.cleanupBytes = cleanupBytes
        self.duplicateGroups = duplicateGroups
        self.duplicateBytes = duplicateBytes
        self.startupItemCount = startupItemCount
        self.loadedStartupCount = loadedStartupCount
        self.availableUpdates = availableUpdates
        self.memoryPercent = memoryPercent
        self.diskFreeBytes = diskFreeBytes
        self.diskTotalBytes = diskTotalBytes
        self.browserCacheBytes = browserCacheBytes
    }
}

/// Runs the combined Smart Care flow. The malware stage is delegated to a
/// caller-supplied closure (the UI passes its ScanCoordinator run) so this
/// service stays scanner-agnostic.
public enum SmartCareService {
    public static func run(
        roots: [String] = ClutterFinder.defaultRoots,
        malwareScan: () async throws -> (total: Int, criticalHigh: Int)
    ) async throws -> SmartCareReport {
        let started = Date()
        async let malware = try await malwareScan()
        async let cleanup = CleanupService.scan()
        async let duplicates = DuplicateFinder.find(in: roots)
        async let browsers = BrowserCleaner.footprints()
        let startup = await StartupManagerService.items()
        let snapshot = SystemMonitor.snapshot()

        let m = try await malware
        let clean = await cleanup
        let dupes = await duplicates
        let browserList = await browsers

        return SmartCareReport(
            startedAt: started,
            malwareFindings: m.total,
            criticalHighFindings: m.criticalHigh,
            cleanupItemCount: clean.count,
            cleanupBytes: clean.reduce(0) { $0 + $1.sizeBytes },
            duplicateGroups: dupes.count,
            duplicateBytes: DuplicateFinder.reclaimableBytes(in: dupes),
            startupItemCount: startup.count,
            loadedStartupCount: startup.filter(\.isLoaded).count,
            availableUpdates: 0, // filled by the Applications tab check
            memoryPercent: snapshot.memoryPercent,
            diskFreeBytes: snapshot.freeDiskBytes,
            diskTotalBytes: snapshot.totalDiskBytes,
            browserCacheBytes: browserList.reduce(0) { $0 + $1.cacheBytes }
        )
    }
}
