import Foundation
import AppKit

/// Manages macOS permissions required for scanning.
public struct PermissionManager {
    public static let shared = PermissionManager()
    
    public init() {}
    
    /// Heuristic check for Full Disk Access. The test paths are normally
    /// readable, so this is approximate — prefer the per-path statuses
    /// from `pathStatuses()` for diagnostics.
    public var hasFullDiskAccess: Bool {
        let testPaths = [
            "/Library/Application Support",
            "/Library/LaunchAgents",
            "/private/var/tmp"
        ]
        
        for path in testPaths {
            if !FileManager.default.isReadableFile(atPath: path) {
                return false
            }
        }
        return true
    }
    
    /// Directories the scanners rely on.
    public func criticalPaths() -> [String] {
        [
            "/Applications",
            "/Library/Application Support",
            "/Library/LaunchAgents",
            "/Library/LaunchDaemons",
            "/usr/local/bin",
            "/opt/homebrew",
            "/private/tmp",
            "/private/var/tmp",
            NSHomeDirectory() + "/Library/Application Support",
            NSHomeDirectory() + "/Library/LaunchAgents",
            NSHomeDirectory() + "/Downloads",
            NSHomeDirectory() + "/Desktop",
            NSHomeDirectory() + "/Documents"
        ]
    }
    
    /// Readability of each critical path.
    public func pathStatuses() -> [(path: String, readable: Bool)] {
        criticalPaths().map { ($0, FileManager.default.isReadableFile(atPath: $0)) }
    }
    
    /// Returns a list of paths that are inaccessible.
    public func inaccessiblePaths() -> [String] {
        criticalPaths().filter { !FileManager.default.isReadableFile(atPath: $0) }
    }
    
    /// Opens System Settings to the Full Disk Access pane.
    public func requestFullDiskAccess() {
        let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles")!
        NSWorkspace.shared.open(url)
    }
    
    /// Returns user-friendly message for missing permissions.
    public var permissionMessage: String {
        """
        MacGuard Pro requires Full Disk Access to scan system directories for threats.
        
        Without this permission, the following locations cannot be scanned:
        \(inaccessiblePaths().joined(separator: "\n"))
        
        To grant access:
        1. Open System Settings → Privacy & Security → Full Disk Access
        2. Click the + button and add MacGuard Pro
        3. Enable the toggle for MacGuard Pro
        4. Restart the app when prompted
        """
    }
}
