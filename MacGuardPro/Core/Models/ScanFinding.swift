import Foundation

/// Core finding produced by any scanner.
/// Scanners should not take remediation actions — they only detect and report.
public struct ScanFinding: Identifiable, Codable, Sendable {
    public let id: UUID
    public let scannerID: String
    public let severity: ThreatSeverity
    public let category: ThreatCategory
    public let title: String
    public let detail: String
    public var filePath: String?
    public var sha256: String?
    public var processID: Int?
    public var evidence: [String]
    public var recommendedAction: RecommendedAction
    public var timestamp: Date
    public var isAllowlisted: Bool
    
    public init(id: UUID = UUID(),
         scannerID: String = "",
         severity: ThreatSeverity = .info,
         category: ThreatCategory = .informational,
         title: String = "",
         detail: String = "",
         filePath: String? = nil,
         sha256: String? = nil,
         processID: Int? = nil,
         evidence: [String] = [],
         recommendedAction: RecommendedAction = .ignore,
         timestamp: Date = Date()) {
        self.id = id
        self.scannerID = scannerID
        self.severity = severity
        self.category = category
        self.title = title
        self.detail = detail
        self.filePath = filePath
        self.sha256 = sha256
        self.processID = processID
        self.evidence = evidence
        self.recommendedAction = recommendedAction
        self.timestamp = timestamp
        self.isAllowlisted = false
    }
}