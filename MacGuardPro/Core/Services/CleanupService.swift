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
///
/// Sizes are computed with single-pass child accumulation so scanning
/// large trees (~/Library/Caches, Application Support) stays fast.
public enum CleanupService {
    private static var home: String { NSHomeDirectory() }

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
        let fm = FileManager.default
        var items: [CleanupItem] = []
        func add(_ path: String, _ detail: String, _ size: Int64) {
            if size >= max(minSizeBytes, 1) {
                items.append(CleanupItem(path: path, category: category, sizeBytes: size, detail: detail))
            }
        }
        switch category {
        case .systemCaches:
            for child in FileSizeHelper.childSizes(of: "/Library/Caches") {
                add(child.path, "System-wide caches", child.sizeBytes)
            }
            let safari = home + "/Library/Caches/com.apple.Safari"
            if fm.fileExists(atPath: safari) {
                add(safari, "Safari cache", FileSizeHelper.size(atPath: safari))
            }
        case .appCaches:
            for child in FileSizeHelper.childSizes(of: home + "/Library/Caches") where child.name != "com.apple.Safari" {
                add(child.path, "Per-user app caches", child.sizeBytes)
            }
        case .logFiles:
            for (path, detail) in [(home + "/Library/Logs", "User logs"), ("/Library/Logs", "System logs"), ("/var/log", "System log files")] where fm.fileExists(atPath: path) {
                add(path, detail, FileSizeHelper.size(atPath: path))
            }
        case .brokenDownloads:
            items.append(contentsOf: brokenDownloads(in: home + "/Downloads", minSize: minSizeBytes))
        case .languageFiles:
            items.append(contentsOf: languageFiles(minSize: minSizeBytes))
        case .leftoverAppData:
            items.append(contentsOf: leftoverAppData(minSize: minSizeBytes))
        case .developerCaches:
            for (path, detail) in [
                (home + "/.cache", "Tool caches (~/.cache)"),
                (home + "/Library/Caches/pip", "pip cache"),
                (home + "/Library/Caches/Yarn", "Yarn cache"),
                (home + "/Library/Developer/Xcode/DerivedData", "Xcode DerivedData"),
                (home + "/Library/Developer/CoreSimulator", "Simulator runtimes cache"),
            ] where fm.fileExists(atPath: path) {
                add(path, detail, FileSizeHelper.size(atPath: path))
            }
        case .trash:
            let trash = home + "/.Trash"
            if fm.fileExists(atPath: trash) {
                add(trash, "Trash contents", FileSizeHelper.size(atPath: trash))
            }
        }
        return items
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
    /// not the user's preferred language.
    private static func languageFiles(minSize: Int64) -> [CleanupItem] {
        let preferred = Locale.preferredLanguages.first.map { String($0.prefix(2)).lowercased() } ?? "en"
        let fm = FileManager.default
        var out: [CleanupItem] = []
        for appsDir in ["/Applications", home + "/Applications"] {
            guard let apps = try? fm.contentsOfDirectory(atPath: appsDir) else { continue }
            for app in apps where app.hasSuffix(".app") {
                let resPath = ((appsDir as NSString).appendingPathComponent(app) as NSString).appendingPathComponent("Contents/Resources")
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
    private static func leftoverAppData(minSize: Int64) -> [CleanupItem] {
        let fm = FileManager.default
        let supportDir = home + "/Library/Application Support"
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
        for child in FileSizeHelper.childSizes(of: supportDir) {
            let lower = child.name.lowercased()
            if SystemMonitor.knownSupportDirs.contains(lower) { continue }
            let matched = appNames.contains { app in lower.contains(app) || app.contains(lower) }
            if matched { continue }
            if child.sizeBytes >= max(minSize, 1024 * 1024) {
                out.append(CleanupItem(path: child.path, category: .leftoverAppData, sizeBytes: child.sizeBytes, detail: "No matching app in /Applications"))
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