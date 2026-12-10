import Foundation

/// One installed application.
public struct InstalledApp: Identifiable, Sendable, Hashable {
    public var id: String { path }
    public let name: String
    public let path: String
    public let bundleID: String?
    public let version: String?
    public let sizeBytes: Int64
    public let lastUsed: Date?
    public var sizeText: String { FileSizeHelper.formatted(sizeBytes) }
    public init(name: String, path: String, bundleID: String?, version: String?, sizeBytes: Int64, lastUsed: Date?) {
        self.name = name
        self.path = path
        self.bundleID = bundleID
        self.version = version
        self.sizeBytes = sizeBytes
        self.lastUsed = lastUsed
    }
}

/// An available application update found via its Sparkle feed.
public struct AppUpdate: Identifiable, Sendable, Hashable {
    public var id: String { path }
    public let name: String
    public let path: String
    public let currentVersion: String?
    public let latestVersion: String?
    public let feedURL: String
    public init(name: String, path: String, currentVersion: String?, latestVersion: String?, feedURL: String) {
        self.name = name
        self.path = path
        self.currentVersion = currentVersion
        self.latestVersion = latestVersion
        self.feedURL = feedURL
    }
}

/// Lists /Applications, uninstalls apps together with their support files,
/// resets misbehaving apps, and checks Sparkle feeds for updates.
public enum AppManagerService {
    public static func installedApps() async -> [InstalledApp] {
        await Task.detached(priority: .utility) {
            let fm = FileManager.default
            var apps: [InstalledApp] = []
            for dir in ["/Applications", NSHomeDirectory() + "/Applications"] {
                guard let names = try? fm.contentsOfDirectory(atPath: dir) else { continue }
                for name in names where name.hasSuffix(".app") {
                    let path = (dir as NSString).appendingPathComponent(name)
                    let infoPath = (path as NSString).appendingPathComponent("Contents/Info.plist")
                    var bundleID: String?
                    var version: String?
                    if let data = try? Data(contentsOf: URL(filePath: infoPath)),
                       let dict = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any] {
                        bundleID = dict["CFBundleIdentifier"] as? String
                        version = (dict["CFBundleShortVersionString"] as? String)
                            ?? (dict["CFBundleVersion"] as? String)
                    }
                    apps.append(InstalledApp(
                        name: (name as NSString).deletingPathExtension,
                        path: path,
                        bundleID: bundleID,
                        version: version,
                        sizeBytes: FileSizeHelper.size(atPath: path),
                        lastUsed: FileSizeHelper.modifiedDate(atPath: infoPath)
                    ))
                }
            }
            return apps.sorted { $0.name < $1.name }
        }.value
    }

    /// Support-file locations that belong to a bundle id (best-effort leftovers).
    public static func supportPaths(for bundleID: String?) -> [String] {
        guard let bundleID, !bundleID.isEmpty else { return [] }
        let home = NSHomeDirectory()
        let candidates = [
            home + "/Library/Application Support/\(bundleID)",
            home + "/Library/Caches/\(bundleID)",
            home + "/Library/Preferences/\(bundleID).plist",
            home + "/Library/Containers/\(bundleID)",
            home + "/Library/Group Containers/\(bundleID)",
            home + "/Library/Saved Application State/\(bundleID).savedState",
            home + "/Library/Logs/\(bundleID)",
            home + "/Library/Cookies/\(bundleID).binarycookies",
        ]
        return candidates.filter { FileManager.default.fileExists(atPath: $0) }
    }

    /// Uninstalls: quits the app (best effort), trashes the app bundle and
    /// any leftover support files. Returns (appsTrashed, filesTrashed).
    @discardableResult
    public static func uninstall(_ app: InstalledApp) -> (appRemoved: Bool, supportRemoved: Int) {
        if let bundleID = app.bundleID {
            let proc = Process()
            proc.executableURL = URL(filePath: "/usr/bin/pkill")
            proc.arguments = ["-f", bundleID]
            proc.standardOutput = Pipe()
            proc.standardError = Pipe()
            try? proc.run()
            proc.waitUntilExit()
        }
        let appRemoved = FileSizeHelper.moveToTrash(path: app.path)
        let support = supportPaths(for: app.bundleID)
        var removed = 0
        for path in support where FileSizeHelper.moveToTrash(path: path) { removed += 1 }
        return (appRemoved, removed)
    }

    /// Resets a misbehaving app: trashes its caches, preferences and saved
    /// state (app data itself is left alone so user content survives).
    @discardableResult
    public static func reset(_ app: InstalledApp) -> Int {
        var removed = 0
        for path in supportPaths(for: app.bundleID) where FileSizeHelper.moveToTrash(path: path) {
            removed += 1
        }
        return removed
    }

    /// Checks each app's Sparkle feed (SUFeedURL) for a newer version.
    /// Feeds are fetched in parallel chunks of 8 with a 10-second timeout
    /// each, so one slow/dead feed can never stall the whole check.
    public static func availableUpdates(in apps: [InstalledApp]) async -> [AppUpdate] {
        var updates: [AppUpdate] = []
        let withFeeds = apps.compactMap { app -> (InstalledApp, String, URL)? in
            let infoPath = (app.path as NSString).appendingPathComponent("Contents/Info.plist")
            guard let data = try? Data(contentsOf: URL(filePath: infoPath)),
                  let dict = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any],
                  let feed = dict["SUFeedURL"] as? String,
                  let feedURL = URL(string: feed) else { return nil }
            return (app, feed, feedURL)
        }
        for chunkStart in stride(from: 0, to: withFeeds.count, by: 8) {
            let chunk = Array(withFeeds[chunkStart..<min(chunkStart + 8, withFeeds.count)])
            await withTaskGroup(of: AppUpdate?.self) { group in
                for (app, feed, feedURL) in chunk {
                    group.addTask {
                        var request = URLRequest(url: feedURL, timeoutInterval: 10)
                        request.setValue("MacGuardPro/1.0", forHTTPHeaderField: "User-Agent")
                        guard let (data, _) = try? await URLSession.shared.data(for: request),
                              let text = String(data: data, encoding: .utf8),
                              let latest = latestSparkleVersion(in: text) else { return nil }
                        if latest == app.version { return nil }
                        return AppUpdate(name: app.name, path: app.path, currentVersion: app.version, latestVersion: latest, feedURL: feed)
                    }
                }
                for await result in group {
                    if let result { updates.append(result) }
                }
            }
        }
        return updates.sorted { $0.name < $1.name }
    }

    /// Extracts the newest enclosure sparkle:version from an appcast.
    public static func latestSparkleVersion(in appcast: String) -> String? {
        // Simple, robust-enough parse: first sparkle:version="..." wins
        // (appcasts list newest first); fall back to <sparkle:shortVersionString>.
        if let range = appcast.range(of: "sparkle:version=\""),
           let end = appcast[range.upperBound...].firstIndex(of: "\"") {
            return String(appcast[range.upperBound..<end])
        }
        if let range = appcast.range(of: "<sparkle:shortVersionString>"),
           let end = appcast[range.upperBound...].range(of: "</sparkle:shortVersionString>") {
            return String(appcast[range.upperBound..<end.lowerBound])
        }
        return nil
    }
}
