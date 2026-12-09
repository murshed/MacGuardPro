import Foundation

/// Threat intelligence signature for matching against scan findings
public struct Signature: Codable {
    public let id: UUID
    public let name: String
    public let pattern: String  // regex pattern or file hash prefix
    public let category: ThreatCategory
    public let severity: ThreatSeverity
    public let description: String
    public let source: String   // source of the signature (e.g., "OpenPhish", "VirusTotal")
    public let lastUpdated: Date
    
    public init(id: UUID = UUID(),
                name: String,
                pattern: String,
                category: ThreatCategory,
                severity: ThreatSeverity,
                description: String,
                source: String = "unknown",
                lastUpdated: Date = Date()) {
        self.id = id
        self.name = name
        self.pattern = pattern
        self.category = category
        self.severity = severity
        self.description = description
        self.source = source
        self.lastUpdated = lastUpdated
    }
}

/// Manages threat intelligence signatures loaded from JSON files
public final class SignatureDatabase {
    private var signatures: [Signature]
    private let queue = DispatchQueue(label: "com.macguardpro.signatures", qos: .userInitiated)
    
    public var count: Int {
        queue.sync { signatures.count }
    }
    
    public init(contentsOf directory: String? = nil) {
        self.signatures = []
        
        // Load signatures from bundled resources if directory provided
        if let directory = directory {
            let url = URL(filePath: directory)
            loadSignatures(from: url)
        } else {
            // Try loading from bundle
            loadSignaturesFromBundle()
        }
    }
    
    /// Load signatures from a directory URL
    /// - Parameter url: Directory containing signature JSON files
    public func loadSignatures(from url: URL) {
        queue.sync {
            do {
                let resources = try FileManager.default.contentsOfDirectory(at: url, includingPropertiesForKeys: nil)
                for resourceURL in resources where resourceURL.pathExtension == "json" {
                    let data = try Data(contentsOf: resourceURL)
                    let decoder = JSONDecoder()
                    decoder.dateDecodingStrategy = .iso8601
                    
                    // Try decoding as single signature or array.
                    // Duplicates (same id) are skipped so a downloaded feed
                    // can be merged with the bundled set without double-matching.
                    if let signature = try? decoder.decode(Signature.self, from: data) {
                        if !signatures.contains(where: { $0.id == signature.id }) {
                            signatures.append(signature)
                        }
                    } else if let decoded = try? decoder.decode([Signature].self, from: data) {
                        for signature in decoded where !signatures.contains(where: { $0.id == signature.id }) {
                            signatures.append(signature)
                        }
                    }
                }
            } catch {
                print("SignatureDatabase: Failed to load signatures from \(url): \(error)")
            }
        }
    }
    
    /// Load signatures from the app bundle (SPM resource bundle: Resources/Signatures/)
    private func loadSignaturesFromBundle() {
        guard let resourceURL = Bundle.module.resourceURL else {
            print("SignatureDatabase: No resource bundle available")
            return
        }
        // SPM .process("Resources") flattens single-level folders into the bundle
        // root (Contents/Resources/default-signatures.json), so check both the
        // Signatures subdir and the resource root.
        let candidates = [
            resourceURL.appendingPathComponent("Signatures", isDirectory: true),
            resourceURL,
        ]
        guard let signaturesDir = candidates.first(where: { FileManager.default.fileExists(atPath: $0.path) }) else {
            print("SignatureDatabase: No bundled signatures found")
            return
        }
        loadSignatures(from: signaturesDir)
    }
    
    /// Check which signatures match the given finding.
    ///
    /// A signature matches when its pattern appears (case-insensitive substring)
    /// in the finding's title, file path, or evidence strings. Category and
    /// severity are descriptive metadata and never trigger a match on their own
    /// (previous category-based matching produced false positives, e.g. every
    /// networkAnomaly finding "matching" the netcat signature). The signature's
    /// own severity is reported with the match for triage.
    /// - Parameter finding: The scan finding to check
    /// - Returns: Matching signatures, or empty array
    public func matches(_ finding: ScanFindingRecord) -> [Signature] {
        let haystacks = [finding.title, finding.filePath ?? ""] + finding.evidence
        return queue.sync {
            signatures.filter { signature in
                guard !signature.pattern.isEmpty else { return false }
                return haystacks.contains { $0.localizedCaseInsensitiveContains(signature.pattern) }
            }
        }
    }
    
    /// Get signatures by category
    /// - Parameter category: The threat category to filter by
    /// - Returns: Signatures matching the category
    public func signatures(for category: ThreatCategory) -> [Signature] {
        queue.sync { signatures.filter { $0.category == category } }
    }
    
    /// Get signatures by severity
    /// - Parameter severity: The minimum severity to filter by
    /// - Returns: Signatures with severity >= the given level
    public func signatures(severity: ThreatSeverity) -> [Signature] {
        queue.sync { signatures.filter { $0.severity.sortOrder <= severity.sortOrder } }
    }
}


// MARK: - Signature JSON Structure (for documentation)

// struct Signature: Codable {
//     var id: UUID
//     var name: String
//     var pattern: String
//     var category: ThreatCategory
//     var severity: ThreatSeverity
//     var description: String
//     var source: String
//     var lastUpdated: Date
// }