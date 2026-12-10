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
            let skipDirs: Set<String> = ["node_modules", ".git", ".build", "Pods", "DerivedData", "vendor", "target"]
            for root in roots {
                guard let enumerator = fm.enumerator(at: URL(filePath: root), includingPropertiesForKeys: [.isRegularFileKey, .fileSizeKey, .isDirectoryKey], options: []) else { continue }
                for case let url as URL in enumerator {
                    let values = try? url.resourceValues(forKeys: [.isRegularFileKey, .isDirectoryKey, .fileSizeKey])
                    if values?.isDirectory == true, skipDirs.contains(url.lastPathComponent) {
                        enumerator.skipDescendants()
                        continue
                    }
                    guard values?.isRegularFile == true else { continue }
                    let size = Int64(values?.fileSize ?? 0)
                    // Hashing multi-GB files is never worth it for duplicates.
                    if size >= minSizeBytes, size < 2 * 1024 * 1024 * 1024 {
                        bySize[size, default: []].append(url.path)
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
            var seenImages = 0
            for root in roots {
                guard let enumerator = fm.enumerator(atPath: root) else { continue }
                for case let file as String in enumerator {
                    let ext = (file as NSString).pathExtension.lowercased()
                    guard imageExtensions.contains(ext) else { continue }
                    let full = (root as NSString).appendingPathComponent(file)
                    if seenImages >= 4000 { break }
                    let fsize = Int64(((try? fm.attributesOfItem(atPath: full))?[.size] as? NSNumber)?.int64Value ?? 0)
                    if fsize > 30 * 1024 * 1024 { continue }
                    seenImages += 1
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

    /// Bucket key from a 96px thumbnail: dimensions rounded to /64px +
    /// average RGB bucketed to /32. Thumbnails keep large photos fast.
    static func fingerprint(path: String) -> String? {
        guard let source = CGImageSourceCreateWithURL(URL(filePath: path) as CFURL, nil) else { return nil }
        let thumbOptions: [CFString: Any] = [
            kCGImageSourceCreateThumbnailFromImageAlways: true,
            kCGImageSourceCreateThumbnailWithTransform: true,
            kCGImageSourceThumbnailMaxPixelSize: 96,
        ]
        guard let image = CGImageSourceCreateThumbnailAtIndex(source, 0, thumbOptions as CFDictionary) else { return nil }
        let origProps = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [String: Any]
        let origW = (origProps?[kCGImagePropertyPixelWidth as String] as? NSNumber)?.intValue ?? image.width
        let origH = (origProps?[kCGImagePropertyPixelHeight as String] as? NSNumber)?.intValue ?? image.height
        var avgR = 0, avgG = 0, avgB = 0
        var sampleCount = 0
        if let provider = image.dataProvider,
           let data = provider.data,
           let bytes = CFDataGetBytePtr(data) {
            let bpr = image.bytesPerRow
            let bpp = max(image.bitsPerPixel / 8, 1)
            var y = 0
            while y < image.height {
                var x = 0
                while x < image.width {
                    let offset = y * bpr + x * bpp
                    if offset + 2 < CFDataGetLength(data) {
                        avgR += Int(bytes[offset])
                        avgG += Int(bytes[offset + 1])
                        avgB += Int(bytes[offset + 2])
                        sampleCount += 1
                    }
                    x += 1
                }
                y += 1
            }
        }
        guard sampleCount > 0 else { return nil }
        let r = (avgR / sampleCount / 32) * 32
        let g = (avgG / sampleCount / 32) * 32
        let b = (avgB / sampleCount / 32) * 32
        let w = (origW / 64) * 64
        let h = (origH / 64) * 64
        return "\(w)x\(h)-\(r),\(g),\(b)"
    }
}
