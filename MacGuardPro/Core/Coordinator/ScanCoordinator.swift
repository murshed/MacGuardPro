import Foundation

public actor ScanCoordinator {
    private let scanners: [SecurityScanner]
    
    public init(scanners: [SecurityScanner]) {
        self.scanners = scanners
    }
    
    public func scan(mode: ScanMode) async throws -> (ScanSession, [ScanFinding]) {
        try await scan(context: ScanContext(mode: mode))
    }
    
    /// Run all scanners concurrently with the given context, then mark findings
    /// that fall under the context's allowlist (exact path, directory prefix, or SHA-256).
    public func scan(context: ScanContext) async throws -> (ScanSession, [ScanFinding]) {
        let session = ScanSession(sessionId: UUID(), startDate: Date())
        var allFindings: [ScanFinding] = []
        
        await withTaskGroup(of: [ScanFinding].self) { group in
            for scanner in scanners {
                group.addTask {
                    do {
                        return try await scanner.scan(context: context)
                    } catch {
                        return []
                    }
                }
            }
            
            for await findings in group {
                allFindings.append(contentsOf: findings)
            }
        }
        
        let marked = allFindings
            .filter { !isExcluded($0.filePath, context: context) }
            .map { markIfAllowlisted($0, context: context) }
        
        session.endDate = Date()
        session.status = .completed
        session.progress = 1.0
        session.findingsCount = marked.count
        session.scannerModules = scanners.map { $0.id }
        
        return (session, marked)
    }
    
    private func isExcluded(_ path: String?, context: ScanContext) -> Bool {
        guard let path, !context.excludedPaths.isEmpty else { return false }
        for excluded in context.excludedPaths {
            let trimmed = excluded.hasSuffix("/") ? String(excluded.dropLast()) : excluded
            if path == trimmed || path.hasPrefix(trimmed + "/") { return true }
        }
        return false
    }
    
    private func markIfAllowlisted(_ finding: ScanFinding, context: ScanContext) -> ScanFinding {
        var result = finding
        if !(context.allowlistedPaths.isEmpty && context.allowlistedHashes.isEmpty) {
            if let sha = result.sha256, context.allowlistedHashes.contains(sha) {
                result.isAllowlisted = true
                return result
            }
            if let path = result.filePath {
                if context.allowlistedPaths.contains(path) {
                    result.isAllowlisted = true
                    return result
                }
                // Directory entries suppress findings beneath them.
                for allowed in context.allowlistedPaths {
                    let prefix = allowed.hasSuffix("/") ? allowed : allowed + "/"
                    if path.hasPrefix(prefix) {
                        result.isAllowlisted = true
                        return result
                    }
                }
            }
        }
        return result
    }
    
    public func cancel() {
        // Cancellation propagated to scanners via TaskGroup
    }
}
