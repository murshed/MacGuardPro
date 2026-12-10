import Foundation

/// Categories of clutter MacGuard Pro can find and clean.
public enum CleanupCategory: String, CaseIterable, Sendable, Hashable {
    case systemCaches = "System Caches"
    case appCaches = "App Caches"
    case logFiles = "Log Files"
    case brokenDownloads = "Broken Downloads"
    case languageFiles = "Language Files"
    case leftoverAppData = "Leftover App Data"
    case developerCaches = "Developer Caches"
    case trash = "Trash"

    public var symbol: String {
        switch self {
        case .systemCaches: return "gearshape.2"
        case .appCaches: return "app.badge"
        case .logFiles: return "doc.text"
        case .brokenDownloads: return "arrow.down.circle"
        case .languageFiles: return "character.bubble"
        case .leftoverAppData: return "doc.on.doc"
        case .developerCaches: return "hammer"
        case .trash: return "trash"
        }
    }
}

/// One cleanable item found by CleanupService.
public struct CleanupItem: Identifiable, Sendable, Hashable {
    public var id: String { path }
    public let path: String
    public let category: CleanupCategory
    public let sizeBytes: Int64
    public let detail: String
    public var sizeText: String { FileSizeHelper.formatted(sizeBytes) }
    public init(path: String, category: CleanupCategory, sizeBytes: Int64, detail: String) {
        self.path = path
        self.category = category
        self.sizeBytes = sizeBytes
        self.detail = detail
    }
}

/// Finds reclaimable clutter. Cleaning always moves items to the Trash
/// (reversible) rather than deleting outright; the UI lets the user
/// review each item in Finder first.
public enum CleanupService {
    private static var home: String { NSHomeDirectory() }

    /// Roots scanned per category. Only paths the current user can read
    /// without Full Disk Access are guaranteed; others simply yield 0.
    private static func roots(for category: CleanupCategory) -> [(path: String, detail: String)] {
        switch category {
        case .systemCaches:
            return [
                ("/Library/Caches", "System-wide caches"),
                (home + "/Library/Caches/com.apple.Safari", "Safari cache"),
            ]
        case .appCaches:
            return [(home + "/Library/Caches", "Per-user app caches")]
        case .logFiles:
            return [
                (home + "/Library/Logs", "User logs"),
                ("/Library/Logs", "System logs"),
                ("/var/log", "System log files"),
            ]
        case .brokenDownloads:
            return [(home + "/Downloads", "Partial / interrupted downloads")]
        case .languageFiles:
            return [(home + "/Library/Preferences", "Unused localizations are subfolders of apps; see detail")]
        case .leftoverAppData:
            return [(home + "/Library/Application Support", "Support files of removed apps")]
        case .developerCaches:
            return [
                (home + "/.cache", "Tool caches (~/.cache)"),
                (home + "/Library/Caches/pip", "pip cache"),
                (home + "/Library/Caches/Yarn", "Yarn cache"),
                (home + "/Library/Developer/Xcode/DerivedData", "Xcode DerivedData"),
                (home + "/Library/Developer/CoreSimulator", "Simulator runtimes cache"),
            ]
        case .trash:
            return [(home + "/.Trash", "Trash contents")]
        }
    }

    public static func scan(categories: [CleanupCategory] = CleanupCategory.allCases,
                            minSizeBytes: Int64 = 0) async -> [CleanupItem] {
        await Task.detached(priority: .utility) {
            var items: [CleanupItem] = []
            for category in categories {
                items.append(contentsOf: scanCategory(category, minSizeBytes: minSizeBytes))
            }
            return items.sorted { $0.sizeBytes > $1.sizeBytes }
        }.value
    }

    public static func scanCategory(_ category: CleanupCategory, minSizeBytes: Int64 = 0) -> [CleanupItem] {
        var items: [CleanupItem] = []
        let fm = FileManager.default
        for root in roots(for: category) {
            switch category {
            case .brokenDownloads:
                items.append(contentsOf: brokenDownloads(in: root.path, minSize: minSizeBytes))
            case .languageFiles:
                items.append(contentsOf: languageFiles(minSize: minSizeBytes))
            case .leftoverAppData:
                items.append(contentsOf: leftoverAppData(in: root.path, minSize: minSizeBytes))
            case .appCaches where root.path.hasSuffix("/Library/Caches"):
                // Per-bundle subfolders, skipping system-critical ones.
                items.append(contentsOf: subfolders(of: root.path, category: category, detail: root.detail, minSize: minSizeBytes, skip: ["com.apple.Safari"]))
            case .systemCaches:
                items.append(contentsOf: subfolders(of: root.path, category: category, detail: root.detail, minSize: minSizeBytes, skip: []))
            default:
                let size = FileSizeHelper.size(atPath: root.path)
                if size > 0, size >= minSizeBytes, fm.fileExists(atPath: root.path) {
                    items.append(CleanupItem(path: root.path, category: category, sizeBytes: size, detail: root.detail))
                }
            }
        }
        return items
    }

    private static func subfolders(of root: String, category: CleanupCategory, detail: String, minSize: Int64, skip: Set<String>) -> [CleanupItem] {
        let fm = FileManager.default
        guard let names = try? fm.contentsOfDirectory(atPath: root) else { return [] }
        var out: [CleanupItem] = []
        for name in names where !skip.contains(name) {
            let path = (root as NSString).appendingPathComponent(name)
            let size = FileSizeHelper.size(atPath: path)
            if size >= max(minSize, 1) {
                out.append(CleanupItem(path: path, category: category, sizeBytes: size, detail: detail))
            }
        }
        return out
    }

    private static func brokenDownloads(in dir: String, minSize: Int64) -> [CleanupItem] {
        let fm = FileManager.default
        guard let names = try? fm.contentsOfDirectory(atPath: dir) else { return [] }
        let partialSuffixes = [".download", ".crdownload", ".part", ".partial", ".tmp", ".dmg.part-download", ".aria2"]
        var out: [CleanupItem] = []
        for name in names {
            let lower = name.lowercased()
            guard partialSuffixes.contains(where: { lower.hasSuffix($0) }) else { continue }
            let path = (dir as NSString).appendingPathComponent(name)
            let size = FileSizeHelper.size(atPath: path)
            if size >= minSize {
                out.append(CleanupItem(path: path, category: .brokenDownloads, sizeBytes: size, detail: "Incomplete download"))
            }
        }
        return out
    }

    /// .lproj localization folders inside /Applications bundles that are
    /// not the user's preferred language. Size is what can be reclaimed.
    private static func languageFiles(minSize: Int64) -> [CleanupItem] {
        let preferred = Locale.preferredLanguages.first.map { String($0.prefix(2)).lowercased() } ?? "en"
        let fm = FileManager.default
        var out: [CleanupItem] = []
        for appsDir in ["/Applications", home + "/Applications"] {
            guard let apps = try? fm.contentsOfDirectory(atPath: appsDir) else { continue }
            for app in apps where app.hasSuffix(".app") {
                let resources = "/Applications/\(app)/Contents/Resources"
                let altPath = (appsDir as NSString).appendingPathComponent(app)
                let resPath = (altPath as NSString).appendingPathComponent("Contents/Resources")
                _ = resources
                guard let subs = try? fm.contentsOfDirectory(atPath: resPath) else { continue }
                for sub in subs where sub.hasSuffix(".lproj") {
                    let lang = String(sub.dropLast(6)).lowercased()
                    if lang.hasPrefix(preferred) { continue }
                    let path = (resPath as NSString).appendingPathComponent(sub)
                    let size = FileSizeHelper.size(atPath: path)
                    if size >= max(minSize, 1024 * 100) {
                        out.append(CleanupItem(path: path, category: .languageFiles, sizeBytes: size, detail: "\(app): unused localization (\(sub))"))
                    }
                }
            }
        }
        return out
    }

    /// Application Support folders whose app no longer exists in /Applications.
    private static func leftoverAppData(in dir: String, minSize: Int64) -> [CleanupItem] {
        let fm = FileManager.default
        guard let names = try? fm.contentsOfDirectory(atPath: dir) else { return [] }
        let appNames: [String] = {
            var all: [String] = []
            for appsDir in ["/Applications", home + "/Applications"] {
                if let apps = try? fm.contentsOfDirectory(atPath: appsDir) {
                    all += apps.map { ($0 as NSString).deletingPathExtension.lowercased() }
                }
            }
            return all
        }()
        var out: [CleanupItem] = []
        for name in names {
            let lower = name.lowercased()
            // Known always-present system/support dirs are never flagged.
            if SystemMonitor.knownSupportDirs.contains(lower) { continue }
            let matched = appNames.contains { app in lower.contains(app) || app.contains(lower) }
            if matched { continue }
            let path = (dir as NSString).appendingPathComponent(name)
            let size = FileSizeHelper.size(atPath: path)
            if size >= max(minSize, 1024 * 1024) {
                out.append(CleanupItem(path: path, category: .leftoverAppData, sizeBytes: size, detail: "No matching app in /Applications"))
            }
        }
        return out
    }

    /// Moves the given items to the Trash. Returns how many were moved.
    @discardableResult
    public static func clean(items: [CleanupItem]) -> Int {
        var moved = 0
        for item in items {
            if FileSizeHelper.moveToTrash(path: item.path) { moved += 1 }
        }
        return moved
    }
}
