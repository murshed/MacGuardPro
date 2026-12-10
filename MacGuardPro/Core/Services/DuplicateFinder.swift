import CryptoKit
import Foundation
import ImageIO

/// A group of byte-identical files.
public struct DuplicateGroup: Identifiable, Sendable, Hashable {
    public var id: String { hash }
    public let hash: String
    public let sizeBytes: Int64
    public let paths: [String]
    public var reclaimableBytes: Int64 { sizeBytes * Int64(max(paths.count - 1, 0)) }
    public var sizeText: String { FileSizeHelper.formatted(sizeBytes) }
    public init(hash: String, sizeBytes: Int64, paths: [String]) {
        self.hash = hash
        self.sizeBytes = sizeBytes
        self.paths = paths
    }
}

/// Finds exact duplicates by SHA-256 (prefiltered by size, so large trees stay fast).
public enum DuplicateFinder {
    public static func find(in roots: [String], minSizeBytes: Int64 = 1024) async -> [DuplicateGroup] {
        await Task.detached(priority: .utility) {
            let fm = FileManager.default
            var bySize: [Int64: [String]] = [:]
            for root in roots {
                guard let enumerator = fm.enumerator(atPath: root) else { continue }
                for case let file as String in enumerator {
                    let full = (root as NSString).appendingPathComponent(file)
                    var isDir: ObjCBool = false
                    guard fm.fileExists(atPath: full, isDirectory: &isDir), !isDir.boolValue else { continue }
                    let attrs = try? fm.attributesOfItem(atPath: full)
                    let size = Int64((attrs?[.size] as? NSNumber)?.int64Value ?? 0)
                    if size >= minSizeBytes {
                        bySize[size, default: []].append(full)
                    }
                }
            }
            var groups: [DuplicateGroup] = []
            for (size, paths) in bySize where paths.count > 1 {
                var byHash: [String: [String]] = [:]
                for path in paths {
                    if let hash = try? sha256OfFile(path) {
                        byHash[hash, default: []].append(path)
                    }
                }
                for (hash, dupPaths) in byHash where dupPaths.count > 1 {
                    groups.append(DuplicateGroup(hash: hash, sizeBytes: size, paths: dupPaths.sorted()))
                }
            }
            return groups.sorted { $0.reclaimableBytes > $1.reclaimableBytes }
        }.value
    }

    /// Total bytes recoverable by keeping one copy of each group.
    public static func reclaimableBytes(in groups: [DuplicateGroup]) -> Int64 {
        groups.reduce(0) { $0 + $1.reclaimableBytes }
    }
}

/// Very similar (not necessarily identical) images, grouped by pixel
/// dimensions + average colour. Good enough to surface re-exported photos.
public struct SimilarImageGroup: Identifiable, Sendable, Hashable {
    public var id: String { key }
    public let key: String
    public let paths: [String]
    public init(key: String, paths: [String]) {
        self.key = key
        self.paths = paths
    }
}

public enum SimilarImageFinder {
    private static let imageExtensions: Set<String> = ["jpg", "jpeg", "png", "heic", "tif", "tiff", "gif", "bmp", "webp"]

    public static func find(in roots: [String]) async -> [SimilarImageGroup] {
        await Task.detached(priority: .utility) {
            let fm = FileManager.default
            var byKey: [String: [String]] = [:]
            for root in roots {
                guard let enumerator = fm.enumerator(atPath: root) else { continue }
                for case let file as String in enumerator {
                    let ext = (file as NSString).pathExtension.lowercased()
                    guard imageExtensions.contains(ext) else { continue }
                    let full = (root as NSString).appendingPathComponent(file)
                    if let key = fingerprint(path: full) {
                        byKey[key, default: []].append(full)
                    }
                }
            }
            return byKey.filter { $0.value.count > 1 }
                .map { SimilarImageGroup(key: $0.key, paths: $0.value.sorted()) }
                .sorted { $0.paths.count > $1.paths.count }
        }.value
    }

    /// Bucket key: dimensions rounded to /64px + average RGB bucketed to /32.
    static func fingerprint(path: String) -> String? {
        guard let source = CGImageSourceCreateWithURL(URL(filePath: path) as CFURL, nil),
              let props = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [String: Any],
              let image = CGImageSourceCreateImageAtIndex(source, 0, nil) else { return nil }
        let width = image.width
        let height = image.height
        guard width > 0, height > 0 else { return nil }
        var avgR = 0, avgG = 0, avgB = 0
        var sampleCount = 0
        let stepX = max(width / 32, 1)
        let stepY = max(height / 32, 1)
        if let provider = image.dataProvider,
           let data = provider.data,
           let bytes = CFDataGetBytePtr(data) {
            let bpr = image.bytesPerRow
            let bpp = image.bitsPerPixel / 8
            var y = 0
            while y < height {
                var x = 0
                while x < width {
                    let offset = y * bpr + x * bpp
                    if offset + 2 < CFDataGetLength(data) {
                        avgR += Int(bytes[offset])
                        avgG += Int(bytes[offset + 1])
                        avgB += Int(bytes[offset + 2])
                        sampleCount += 1
                    }
                    x += stepX
                }
                y += stepY
            }
        }
        guard sampleCount > 0 else { return nil }
        let r = (avgR / sampleCount / 32) * 32
        let g = (avgG / sampleCount / 32) * 32
        let b = (avgB / sampleCount / 32) * 32
        let w = (width / 64) * 64
        let h = (height / 64) * 64
        return "\(w)x\(h)-\(r),\(g),\(b)"
    }
}
