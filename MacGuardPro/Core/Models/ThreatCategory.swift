import Foundation

public enum ThreatCategory: String, CaseIterable, Codable, Sendable {
    case malware, trojan, ransomware, spyware, adware, keylogger
    case backdoor, cryptominer, credentialStealer, browserHijacker
    case suspiciousScript, maliciousPackage, exposedCredential
    case unauthorizedPersistence, suspiciousProcess, networkAnomaly
    case vulnerableDependency, wordpressIssue, databaseIssue
    case misconfiguration, informational
    
    public var displayName: String {
        switch self {
        case .malware: return "Malware"
        case .trojan: return "Trojan"
        case .ransomware: return "Ransomware"
        case .spyware: return "Spyware"
        case .adware: return "Adware"
        case .keylogger: return "Keylogger"
        case .backdoor: return "Backdoor"
        case .cryptominer: return "Cryptominer"
        case .credentialStealer: return "Credential Stealer"
        case .browserHijacker: return "Browser Hijacker"
        case .suspiciousScript: return "Suspicious Script"
        case .maliciousPackage: return "Malicious Package"
        case .exposedCredential: return "Exposed Credential"
        case .unauthorizedPersistence: return "Unauthorized Persistence"
        case .suspiciousProcess: return "Suspicious Process"
        case .networkAnomaly: return "Network Anomaly"
        case .vulnerableDependency: return "Vulnerable Dependency"
        case .wordpressIssue: return "WordPress Issue"
        case .databaseIssue: return "Database Issue"
        case .misconfiguration: return "Misconfiguration"
        case .informational: return "Informational"
        }
    }
}