import Foundation

/// Shared file-size helpers used by the cleanup / clutter / cloud services.
public enum FileSizeHelper {
    public static func size(atPath path: String) -> Int64 {
        let fm = FileManager.default
        var isDir: ObjCBool = false
        guard fm.fileExists(atPath: path, isDirectory: &isDir) else { return 0 }
        if !isDir.boolValue {
            let attrs = try? fm.attributesOfItem(atPath: path)
            return Int64((attrs?[.size] as? NSNumber)?.int64Value ?? 0)
        }
        guard let enumerator = fm.enumerator(atPath: path) else { return 0 }
        var total: Int64 = 0
        for case let file as String in enumerator {
            let full = (path as NSString).appendingPathComponent(file)
            var childIsDir: ObjCBool = false
            if fm.fileExists(atPath: full, isDirectory: &childIsDir), !childIsDir.boolValue {
                let attrs = try? fm.attributesOfItem(atPath: full)
                total += Int64((attrs?[.size] as? NSNumber)?.int64Value ?? 0)
            }
        }
        return total
    }

    public static func formatted(_ bytes: Int64) -> String {
        ByteCountFormatter.string(fromByteCount: bytes, countStyle: .file)
    }

    /// Moves an item to the Trash (reversible) instead of deleting it outright.
    @discardableResult
    public static func moveToTrash(path: String) -> Bool {
        let url = URL(filePath: path)
        guard FileManager.default.fileExists(atPath: path) else { return false }
        var trashed: NSURL?
        do {
            try FileManager.default.trashItem(at: url, resultingItemURL: &trashed)
            return true
        } catch {
            return false
        }
    }

    public static func modifiedDate(atPath path: String) -> Date? {
        (try? FileManager.default.attributesOfItem(atPath: path))?[.modificationDate] as? Date
    }
}
