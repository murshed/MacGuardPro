import Foundation

/// One browser's cleanable footprint.
public struct BrowserFootprint: Identifiable, Sendable, Hashable {
    public var id: String { browser }
    public let browser: String
    public let cachePaths: [String]
    public let historyPaths: [String]
    public let cacheBytes: Int64
    public let historyBytes: Int64
    public var totalBytes: Int64 { cacheBytes + historyBytes }
    public var cacheText: String { FileSizeHelper.formatted(cacheBytes) }
    public var historyText: String { FileSizeHelper.formatted(historyBytes) }
    public init(browser: String, cachePaths: [String], historyPaths: [String], cacheBytes: Int64, historyBytes: Int64) {
        self.browser = browser
        self.cachePaths = cachePaths
        self.historyPaths = historyPaths
        self.cacheBytes = cacheBytes
        self.historyBytes = historyBytes
    }
}

/// Finds browser caches/history. Clearing moves cache files (and, when
/// requested, history databases) to the Trash; passwords/bookmarks/cookies
/// are never touched.
public enum BrowserCleaner {
    private static var home: String { NSHomeDirectory() }

    private static var definitions: [(name: String, caches: [String], histories: [String])] {
        [
            ("Google Chrome",
             [home + "/Library/Caches/Google/Chrome"],
             [home + "/Library/Application Support/Google/Chrome/Default/History"]),
            ("Chromium",
             [home + "/Library/Caches/Chromium"],
             [home + "/Library/Application Support/Chromium/Default/History"]),
            ("Brave",
             [home + "/Library/Caches/BraveSoftware/Brave-Browser"],
             [home + "/Library/Application Support/BraveSoftware/Brave-Browser/Default/History"]),
            ("Microsoft Edge",
             [home + "/Library/Caches/Microsoft Edge"],
             [home + "/Library/Application Support/Microsoft Edge/Default/History"]),
            ("Firefox",
             [home + "/Library/Caches/Mozilla/Firefox", home + "/Library/Application Support/Mozilla/Firefox/Profiles"],
             []),
            ("Safari",
             [home + "/Library/Caches/com.apple.Safari"],
             [home + "/Library/Safari/History.db"]),
            ("Arc",
             [home + "/Library/Caches/company.thebrowser.Browser"],
             [home + "/Library/Application Support/Arc/User Data/Default/History"]),
        ]
    }

    public static func footprints() async -> [BrowserFootprint] {
        await Task.detached(priority: .utility) {
            definitions.compactMap { def in
                let caches = def.caches.filter { FileManager.default.fileExists(atPath: $0) }
                let histories = def.histories.filter { FileManager.default.fileExists(atPath: $0) }
                guard !caches.isEmpty || !histories.isEmpty else { return nil }
                return BrowserFootprint(
                    browser: def.name,
                    cachePaths: caches,
                    historyPaths: histories,
                    cacheBytes: caches.reduce(0) { $0 + FileSizeHelper.size(atPath: $1) },
                    historyBytes: histories.reduce(0) { $0 + FileSizeHelper.size(atPath: $1) }
                )
            }
        }.value
    }

    /// Moves cache (and optionally history) files to Trash. Browsers should
    /// be quit first; the UI warns about this.
    @discardableResult
    public static func clean(_ footprint: BrowserFootprint, includeHistory: Bool) -> Int {
        var moved = 0
        for path in footprint.cachePaths where FileSizeHelper.moveToTrash(path: path) { moved += 1 }
        if includeHistory {
            for path in footprint.historyPaths {
                // Stop SQLite sidecar files travelling with the DB.
                for suffix in ["", "-wal", "-shm", "-journal"] {
                    _ = FileSizeHelper.moveToTrash(path: path + suffix)
                }
                moved += 1
            }
        }
        return moved
    }
}
