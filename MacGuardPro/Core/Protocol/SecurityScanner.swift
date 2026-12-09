import Foundation

/// Protocol-driven scanner interface. All scanner modules conform to this.
/// Implementations must be independently testable and replaceable.
public protocol SecurityScanner: Sendable {
    var id: String { get }
    var displayName: String { get }
    func scan(context: ScanContext) async throws -> [ScanFinding]
}

/// Results returned by an individual scanner module's progress reporting.
public struct ScannerProgress: Equatable, Sendable {
    public let mode: ScanMode
    public let scannerID: String
    public let filesScanned: Int
    public let findingsFound: Int
    public let currentPath: String?
    public let percentComplete: Double
    
    public init(mode: ScanMode,
                scannerID: String,
                filesScanned: Int = 0,
                findingsFound: Int = 0,
                currentPath: String? = nil,
                percentComplete: Double = 0) {
        self.mode = mode
        self.scannerID = scannerID
        self.filesScanned = filesScanned
        self.findingsFound = findingsFound
        self.currentPath = currentPath
        self.percentComplete = percentComplete
    }
}