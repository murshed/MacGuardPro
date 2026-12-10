import Foundation

/// The modes available for running a scan.
public enum ScanMode: String, CaseIterable, Codable, Sendable {
    case quick, full, developer, wordpress, custom, scheduled, deep
    
    public var displayName: String {
        switch self {
        case .quick: return "Quick Scan"
        case .full: return "Full Scan"
        case .developer: return "Developer Environment"
        case .wordpress: return "WordPress Security"
        case .custom: return "Custom Folder"
        case .scheduled: return "Scheduled Scan"
        case .deep: return "Deep Scan"
        }
    }
    
    public var shortDescription: String {
        switch self {
        case .quick: return "Fast scan of common locations"
        case .full: return "Comprehensive system-wide scan"
        case .developer: return "Focused on dev environments"
        case .wordpress: return "WordPress-specific scan"
        case .custom: return "Scan specific folder"
        case .scheduled: return "Automated scheduled scan"
        case .deep: return "Deep scan — every scanner incl. permissions & credentials"
        }
    }
}

/// Immutable context supplied to every scanner during a run.
public struct ScanContext: Sendable {
    public let mode: ScanMode
    public let startTime: Date
    public let excludedPaths: Set<String>
    public let allowlistedPaths: Set<String>
    public let allowlistedHashes: Set<String>
    public let customPath: String?
    
    public init(mode: ScanMode = .full,
         excludedPaths: Set<String> = [],
         allowlistedPaths: Set<String> = [],
         allowlistedHashes: Set<String> = [],
         customPath: String? = nil) {
        self.mode = mode
        self.startTime = Date()
        self.excludedPaths = excludedPaths
        self.allowlistedPaths = allowlistedPaths
        self.allowlistedHashes = allowlistedHashes
        self.customPath = customPath
    }
}