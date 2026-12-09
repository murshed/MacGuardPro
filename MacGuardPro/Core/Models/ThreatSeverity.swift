import Foundation

public enum ThreatSeverity: String, CaseIterable, Codable, Comparable, Sendable {
    case critical, high, medium, low, info
    
    public var displayName: String { rawValue.capitalized }
    public var sortOrder: Int {
        switch self {
        case .critical: return 0
        case .high: return 1
        case .medium: return 2
        case .low: return 3
        case .info: return 4
        }
    }
    
    public static func < (lhs: ThreatSeverity, rhs: ThreatSeverity) -> Bool {
        // Semantic severity order: info < low < medium < high < critical.
        // (sortOrder is inverted — critical = 0 — so most-severe-first sorters
        // can sort ascending by sortOrder directly, unaffected by this.)
        return lhs.sortOrder > rhs.sortOrder
    }
}