import Foundation

// MARK: - Scan Finding Record (plain class for non-macro build)
public class ScanFindingRecord: Codable {
    public var id: UUID
    public var scannerID: String
    public var severity: ThreatSeverity
    public var category: ThreatCategory
    public var title: String
    public var detail: String
    public var filePath: String?
    public var sha256: String?
    public var processID: Int?
    public var evidence: [String]
    public var recommendedAction: RecommendedAction
    public var timestamp: Date
    public var isAllowlisted: Bool
    
    public init(from finding: ScanFinding) {
        self.id = finding.id
        self.scannerID = finding.scannerID
        self.severity = finding.severity
        self.category = finding.category
        self.title = finding.title
        self.detail = finding.detail
        self.filePath = finding.filePath
        self.sha256 = finding.sha256
        self.processID = finding.processID
        self.evidence = finding.evidence
        self.recommendedAction = finding.recommendedAction
        self.timestamp = finding.timestamp
        self.isAllowlisted = finding.isAllowlisted
    }
    
    public var domainModel: ScanFinding {
        ScanFinding(id: id,
                   scannerID: scannerID,
                   severity: severity,
                   category: category,
                   title: title,
                   detail: detail,
                   filePath: filePath,
                   sha256: sha256,
                   processID: processID,
                   evidence: evidence,
                   recommendedAction: recommendedAction,
                   timestamp: timestamp)
    }
}

// MARK: - Quarantine Record (plain class)
public class QuarantineRecord: Codable {
    public var id: UUID
    public var originalPath: String?
    public var quarantinePath: String
    public var sha256: String?
    public var detectionReason: String
    public var timestamp: Date
    public var status: QuarantineStatus
    
    public enum QuarantineStatus: String, CaseIterable, Codable {
        case quarantined, restored, deleted
    }
    
    public init(originalPath: String?,
         quarantinePath: String,
         sha256: String?,
         detectionReason: String) {
        self.id = UUID()
        self.originalPath = originalPath
        self.quarantinePath = quarantinePath
        self.sha256 = sha256
        self.detectionReason = detectionReason
        self.timestamp = Date()
        self.status = .quarantined
    }
}

// MARK: - Scan Session (plain class)
public class ScanSession: Codable {
    public var sessionId: UUID
    public var startDate: Date
    public var endDate: Date?
    public var status: ScanStatus
    public var scannerModules: [String]
    public var findingsCount: Int
    public var progress: Double
    
    public init(sessionId: UUID = UUID(),
         startDate: Date = Date()) {
        self.sessionId = sessionId
        self.startDate = startDate
        self.endDate = nil
        self.status = .running
        self.scannerModules = []
        self.findingsCount = 0
        self.progress = 0.0
    }
    
    public enum ScanStatus: String, CaseIterable, Codable {
        case running, completed, cancelled
    }
    
    public var duration: TimeInterval {
        endDate?.timeIntervalSince(startDate) ?? 0
    }
    
    public var isCompleted: Bool {
        status == .completed || status == .cancelled
    }
    
    public var isCancelled: Bool {
        status == .cancelled
    }
}

// MARK: - Allowlist Entry (plain class)
public class AllowlistEntry: Codable {
    public var id: UUID
    public var path: String
    public var reason: String
    public var createdAt: Date
    /// Optional SHA-256 hash this entry allowlists (for hash-based entries;
    /// path is empty for those). Optional so older persisted JSON still decodes.
    public var sha256: String?
    
    public init(path: String, reason: String = "", sha256: String? = nil) {
        self.id = UUID()
        self.path = path
        self.reason = reason
        self.createdAt = Date()
        self.sha256 = sha256
    }
}

// MARK: - App Settings (plain class)
public class AppSettings: Codable {
    public var id: UUID
    public var key: String
    public var value: String
    public var updatedAt: Date
    
    public init(key: String, value: String) {
        self.id = UUID()
        self.key = key
        self.value = value
        self.updatedAt = Date()
    }
}