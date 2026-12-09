import Foundation

public enum RecommendedAction: String, CaseIterable, Codable, Sendable {
    case quarantine
    case remove
    case investigate
    case monitor
    case ignore
    case rotateCredential
}

public extension RecommendedAction {
    var displayName: String {
        switch self {
        case .quarantine: return "Quarantine"
        case .remove: return "Remove"
        case .investigate: return "Investigate"
        case .monitor: return "Monitor"
        case .ignore: return "Ignore"
        case .rotateCredential: return "Rotate Credential"
        }
    }
}