import Foundation

/// Shared file-size helpers used by the cleanup / clutter / cloud services.
public enum FileSizeHelper {
    /// Recursive size using fast resource-value enumeration (single pass).
    public static func size(atPath path: String) -> Int64 {
        let fm = FileManager.default
        var isDir: ObjCBool = false
        guard fm.fileExists(atPath: path, isDirectory: &isDir) else { return 0 }
        if !isDir.boolValue {
            let values = try? URL(filePath: path).resourceValues(forKeys: [.fileSizeKey])
            return Int64(values?.fileSize ?? 0)
        }
        var total: Int64 = 0
        let rootURL = URL(filePath: path)
        if let enumerator = fm.enumerator(at: rootURL, includingPropertiesForKeys: [.isRegularFileKey, .fileSizeKey], options: [.skipsHiddenFiles]) {
            for case let url as URL in enumerator {
                let values = try? url.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
                if values?.isRegularFile == true {
                    total += Int64(values?.fileSize ?? 0)
                }
            }
        }
        return total
    }

    /// Sizes of the immediate children of a directory, computed in ONE
    /// enumeration pass over the whole subtree (accumulating per child).
    public static func childSizes(of root: String) -> [(name: String, path: String, sizeBytes: Int64, isDirectory: Bool)] {
        let fm = FileManager.default
        let rootURL = URL(filePath: root)
        guard let top = try? fm.contentsOfDirectory(at: rootURL, includingPropertiesForKeys: [.isDirectoryKey], options: []) else {
            return []
        }
        var sizes: [String: Int64] = [:]
        var isDirByName: [String: Bool] = [:]
        for url in top {
            sizes[url.lastPathComponent] = 0
            isDirByName[url.lastPathComponent] = (try? url.resourceValues(forKeys: [.isDirectoryKey]))?.isDirectory ?? false
        }
        let rootPrefix = root.hasSuffix("/") ? root : root + "/"
        if let enumerator = fm.enumerator(at: rootURL, includingPropertiesForKeys: [.isRegularFileKey, .fileSizeKey], options: []) {
            for case let url as URL in enumerator {
                let values = try? url.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
                guard values?.isRegularFile == true else { continue }
                let path = url.path
                guard path.hasPrefix(rootPrefix) else { continue }
                let rest = String(path.dropFirst(rootPrefix.count))
                let child = rest.split(separator: "/").first.map(String.init) ?? ""
                if let current = sizes[child] {
                    sizes[child] = current + Int64(values?.fileSize ?? 0)
                }
            }
        }
        // Files directly under root that enumeration may miss (hidden skipped is fine).
        return top.map { url in
            let name = url.lastPathComponent
            return (name: name, path: url.path, sizeBytes: sizes[name] ?? 0, isDirectory: isDirByName[name] ?? false)
        }
        .sorted { $0.sizeBytes > $1.sizeBytes }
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
