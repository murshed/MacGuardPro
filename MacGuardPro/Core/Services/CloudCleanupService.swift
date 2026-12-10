import Foundation

/// One cloud-sync folder of interest and its cost.
public struct CloudFolder: Identifiable, Sendable, Hashable {
    public var id: String { path }
    public let service: String
    public let path: String
    public let sizeBytes: Int64
    public let fileCount: Int
    public var sizeText: String { FileSizeHelper.formatted(sizeBytes) }
    public init(service: String, path: String, sizeBytes: Int64, fileCount: Int) {
        self.service = service
        self.path = path
        self.sizeBytes = sizeBytes
        self.fileCount = fileCount
    }
}

/// A single large/old file inside a cloud folder.
public struct CloudItem: Identifiable, Sendable, Hashable {
    public var id: String { path }
    public let service: String
    public let path: String
    public let sizeBytes: Int64
    public let modified: Date?
    public var sizeText: String { FileSizeHelper.formatted(sizeBytes) }
    public init(service: String, path: String, sizeBytes: Int64, modified: Date?) {
        self.service = service
        self.path = path
        self.sizeBytes = sizeBytes
        self.modified = modified
    }
}

/// Inventories local cloud-sync folders (iCloud Drive, Google Drive,
/// OneDrive, Dropbox) so unneeded synced content can be reviewed and
/// cleared from one place. Clearing moves files to Trash.
public enum CloudCleanupService {
    private static var home: String { NSHomeDirectory() }

    public static let knownFolders: [(service: String, paths: [String])] = [
        ("iCloud Drive", [
            home + "/Library/Mobile Documents/com~apple~CloudDocs",
            home + "/Library/CloudStorage/iCloud Drive",
        ]),
        ("Google Drive", [
            home + "/Library/CloudStorage/GoogleDrive",
            home + "/Google Drive",
            home + "/Library/CloudStorage/Google Drive",
        ]),
        ("OneDrive", [
            home + "/Library/CloudStorage/OneDrive",
            home + "/OneDrive",
        ]),
        ("Dropbox", [
            home + "/Library/CloudStorage/Dropbox",
            home + "/Dropbox",
        ]),
    ]

    public static func folders() async -> [CloudFolder] {
        await Task.detached(priority: .utility) {
            var out: [CloudFolder] = []
            for entry in knownFolders {
                for path in entry.paths where FileManager.default.fileExists(atPath: path) {
                    var count = 0
                    if let enumerator = FileManager.default.enumerator(atPath: path) {
                        for case _ as String in enumerator { count += 1 }
                    }
                    out.append(CloudFolder(
                        service: entry.service,
                        path: path,
                        sizeBytes: FileSizeHelper.size(atPath: path),
                        fileCount: count
                    ))
                }
            }
            return out.sorted { $0.sizeBytes > $1.sizeBytes }
        }.value
    }

    /// Largest files across all known cloud folders.
    public static func largestItems(limit: Int = 30) async -> [CloudItem] {
        await Task.detached(priority: .utility) {
            let fm = FileManager.default
            var items: [CloudItem] = []
            for entry in knownFolders {
                for root in entry.paths where fm.fileExists(atPath: root) {
                    guard let enumerator = fm.enumerator(atPath: root) else { continue }
                    for case let file as String in enumerator {
                        let full = (root as NSString).appendingPathComponent(file)
                        var isDir: ObjCBool = false
                        guard fm.fileExists(atPath: full, isDirectory: &isDir), !isDir.boolValue else { continue }
                        let attrs = try? fm.attributesOfItem(atPath: full)
                        let size = Int64((attrs?[.size] as? NSNumber)?.int64Value ?? 0)
                        items.append(CloudItem(service: entry.service, path: full, sizeBytes: size, modified: attrs?[.modificationDate] as? Date))
                    }
                }
            }
            return Array(items.sorted { $0.sizeBytes > $1.sizeBytes }.prefix(limit))
        }.value
    }

    @discardableResult
    public static func clear(items: [CloudItem]) -> Int {
        var moved = 0
        for item in items where FileSizeHelper.moveToTrash(path: item.path) { moved += 1 }
        return moved
    }
}
