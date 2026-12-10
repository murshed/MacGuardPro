import Foundation

/// One background / login item (LaunchAgent, LaunchDaemon or Login Item).
public struct StartupItem: Identifiable, Sendable, Hashable {
    public var id: String { plistPath }
    public let label: String
    public let plistPath: String
    public let scope: String        // "User" or "System"
    public let isLoaded: Bool
    public let program: String?
    public init(label: String, plistPath: String, scope: String, isLoaded: Bool, program: String?) {
        self.label = label
        self.plistPath = plistPath
        self.scope = scope
        self.isLoaded = isLoaded
        self.program = program
    }
}

/// Lists launch agents/daemons and can disable user items by unloading
/// them and moving the plist aside (reversible); system items need admin
/// and are reported without modification.
public enum StartupManagerService {
    private static var userDir: String { NSHomeDirectory() + "/Library/LaunchAgents" }
    private static var systemAgentDir: String { "/Library/LaunchAgents" }
    private static var systemDaemonDir: String { "/Library/LaunchDaemons" }
    private static var disabledDir: String { NSHomeDirectory() + "/Library/Application Support/MacGuardPro/DisabledStartupItems" }

    public static func items() async -> [StartupItem] {
        await Task.detached(priority: .utility) {
            var out: [StartupItem] = []
            out.append(contentsOf: scan(dir: userDir, scope: "User"))
            out.append(contentsOf: scan(dir: systemAgentDir, scope: "System"))
            out.append(contentsOf: scan(dir: systemDaemonDir, scope: "System"))
            return out.sorted { $0.label < $1.label }
        }.value
    }

    private static func scan(dir: String, scope: String) -> [StartupItem] {
        let fm = FileManager.default
        guard let names = try? fm.contentsOfDirectory(atPath: dir) else { return [] }
        var out: [StartupItem] = []
        for name in names where name.hasSuffix(".plist") {
            let path = (dir as NSString).appendingPathComponent(name)
            let label = (name as NSString).deletingPathExtension
            var program: String?
            if let data = try? Data(contentsOf: URL(filePath: path)),
               let dict = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any] {
                program = (dict["Program"] as? String)
                    ?? (dict["ProgramArguments"] as? [String])?.first
            }
            out.append(StartupItem(label: label, plistPath: path, scope: scope, isLoaded: isLoaded(label: label, scope: scope), program: program))
        }
        return out
    }

    static func isLoaded(label: String, scope: String) -> Bool {
        let domain = scope == "User"
            ? "gui/\(getuid())"
            : "system"
        let process = Process()
        process.executableURL = URL(filePath: "/bin/launchctl")
        process.arguments = ["print", "\(domain)/\(label)"]
        process.standardOutput = Pipe()
        process.standardError = Pipe()
        do {
            try process.run()
            process.waitUntilExit()
            return process.terminationStatus == 0
        } catch {
            return false
        }
    }

    /// Disables a user startup item: bootout + move plist to the disabled
    /// folder next to it. System items return false (need admin rights).
    @discardableResult
    public static func disable(_ item: StartupItem) -> Bool {
        guard item.scope == "User" else { return false }
        runLaunchctl(["bootout", "gui/\(getuid())/\(item.label)"])
        let fm = FileManager.default
        try? fm.createDirectory(atPath: disabledDir, withIntermediateDirectories: true)
        let dest = (disabledDir as NSString).appendingPathComponent((item.plistPath as NSString).lastPathComponent)
        do {
            try fm.moveItem(atPath: item.plistPath, toPath: dest)
            return true
        } catch {
            return false
        }
    }

    /// Re-enables a previously disabled item from the disabled folder.
    @discardableResult
    public static func enable(label: String) -> Bool {
        let fm = FileManager.default
        let source = (disabledDir as NSString).appendingPathComponent(label + ".plist")
        let dest = (userDir as NSString).appendingPathComponent(label + ".plist")
        guard fm.fileExists(atPath: source) else { return false }
        do {
            try fm.createDirectory(atPath: userDir, withIntermediateDirectories: true)
            try fm.moveItem(atPath: source, toPath: dest)
            runLaunchctl(["bootstrap", "gui/\(getuid())", dest])
            return true
        } catch {
            return false
        }
    }

    public static func disabledLabels() -> [String] {
        guard let names = try? FileManager.default.contentsOfDirectory(atPath: disabledDir) else { return [] }
        return names.filter { $0.hasSuffix(".plist") }.map { ($0 as NSString).deletingPathExtension }
    }

    private static func runLaunchctl(_ args: [String]) {
        let process = Process()
        process.executableURL = URL(filePath: "/bin/launchctl")
        process.arguments = args
        process.standardOutput = Pipe()
        process.standardError = Pipe()
        try? process.run()
        process.waitUntilExit()
    }
}
