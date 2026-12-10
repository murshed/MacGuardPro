import Foundation

/// One large / old / forgotten file.
public struct ClutterItem: Identifiable, Sendable, Hashable {
    public var id: String { path }
    public let path: String
    public let sizeBytes: Int64
    public let modified: Date?
    public let note: String
    public var sizeText: String { FileSizeHelper.formatted(sizeBytes) }
    public init(path: String, sizeBytes: Int64, modified: Date?, note: String) {
        self.path = path
        self.sizeBytes = sizeBytes
        self.modified = modified
        self.note = note
    }
}

/// Finds large files, old files and forgotten downloads ("My Clutter").
public enum ClutterFinder {
    public static let largeThreshold: Int64 = 200 * 1024 * 1024   // 200 MB
    public static let oldAgeDays = 180

    public static func find(in roots: [String]) async -> [ClutterItem] {
        await Task.detached(priority: .utility) {
            let fm = FileManager.default
            var items: [ClutterItem] = []
            let cutoff = Date().addingTimeInterval(-Double(oldAgeDays) * 86400)
            for root in roots {
                guard let enumerator = fm.enumerator(atPath: root) else { continue }
                for case let file as String in enumerator {
                    let full = (root as NSString).appendingPathComponent(file)
                    var isDir: ObjCBool = false
                    guard fm.fileExists(atPath: full, isDirectory: &isDir), !isDir.boolValue else { continue }
                    let attrs = try? fm.attributesOfItem(atPath: full)
                    let size = Int64((attrs?[.size] as? NSNumber)?.int64Value ?? 0)
                    let modified = attrs?[.modificationDate] as? Date
                    var notes: [String] = []
                    if size >= largeThreshold { notes.append("Large file") }
                    if let modified, modified < cutoff { notes.append("Not modified in \(oldAgeDays)+ days") }
                    if root.hasSuffix("/Downloads"), let modified, modified < cutoff { notes.append("Forgotten download") }
                    if !notes.isEmpty {
                        items.append(ClutterItem(path: full, sizeBytes: size, modified: modified, note: notes.joined(separator: " · ")))
                    }
                }
            }
            return items.sorted { $0.sizeBytes > $1.sizeBytes }
        }.value
    }

    /// Default roots used by the UI when the user has not picked folders.
    public static var defaultRoots: [String] {
        let home = NSHomeDirectory()
        return [
            home + "/Downloads",
            home + "/Documents",
            home + "/Desktop",
            home + "/Pictures",
            home + "/Movies",
            home + "/Music",
        ].filter { FileManager.default.fileExists(atPath: $0) }
    }
}

/// One node of the Space Lens size tree.
public struct SpaceNode: Identifiable, Sendable, Hashable {
    public var id: String { path }
    public let path: String
    public let name: String
    public let sizeBytes: Int64
    public let isDirectory: Bool
    public var sizeText: String { FileSizeHelper.formatted(sizeBytes) }
    public init(path: String, name: String, sizeBytes: Int64, isDirectory: Bool) {
        self.path = path
        self.name = name
        self.sizeBytes = sizeBytes
        self.isDirectory = isDirectory
    }
}

/// Builds a size tree for the Space Lens visual map: top-level children
/// of a root folder with their recursive sizes, largest first.
public enum SpaceLensService {
    public static func tree(forRoot root: String, maxDepthChildren: Int = 40) async -> [SpaceNode] {
        await Task.detached(priority: .utility) {
            let fm = FileManager.default
            guard let names = try? fm.contentsOfDirectory(atPath: root) else { return [] }
            var nodes: [SpaceNode] = []
            for name in names {
                let full = (root as NSString).appendingPathComponent(name)
                var isDir: ObjCBool = false
                let exists = fm.fileExists(atPath: full, isDirectory: &isDir)
                guard exists else { continue }
                nodes.append(SpaceNode(path: full, name: name, sizeBytes: FileSizeHelper.size(atPath: full), isDirectory: isDir.boolValue))
            }
            return Array(nodes.sorted { $0.sizeBytes > $1.sizeBytes }.prefix(maxDepthChildren))
        }.value
    }

    /// Slice-and-dice layout: returns rectangles (as fractions 0...1 of the
    /// canvas) proportional to size, alternating split direction per level.
    /// Depth 1 is enough for the top-level map; nested rows are handled by
    /// re-running tree(forRoot:) on drill-down.
    public static func layout(nodes: [SpaceNode], in rect: CGRect) -> [(node: SpaceNode, frame: CGRect)] {
        guard !nodes.isEmpty else { return [] }
        let total = nodes.reduce(Int64(0)) { $0 + $1.sizeBytes }
        guard total > 0 else { return [] }
        var result: [(SpaceNode, CGRect)] = []
        var remaining = rect
        // 70/30 heuristic: split the longer side.
        for node in nodes {
            let fraction = CGFloat(Double(node.sizeBytes) / Double(total))
            if result.count == nodes.count - 1 {
                result.append((node, remaining))
                break
            }
            if remaining.width >= remaining.height {
                let w = remaining.width * fraction
                result.append((node, CGRect(x: remaining.minX, y: remaining.minY, width: w, height: remaining.height)))
                remaining = CGRect(x: remaining.minX + w, y: remaining.minY, width: remaining.width - w, height: remaining.height)
            } else {
                let h = remaining.height * fraction
                result.append((node, CGRect(x: remaining.minX, y: remaining.minY, width: remaining.width, height: h)))
                remaining = CGRect(x: remaining.minX, y: remaining.minY + h, width: remaining.width, height: remaining.height - h)
            }
        }
        return result
    }
}
