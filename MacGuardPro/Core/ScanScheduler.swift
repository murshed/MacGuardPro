import Foundation
import Dispatch

/// Schedules and manages periodic scans using LaunchAgent.
public final class ScanScheduler {

    private let coordinator: ScanCoordinator
    private var timer: DispatchSourceTimer?
    private var interval: TimeInterval = 3600 // default 1 hour

    public init(coordinator: ScanCoordinator) {
        self.coordinator = coordinator
    }

    /// Schedule a scan to run every `interval` seconds.
    /// - Parameters:
    ///   - interval: Seconds between scans (minimum 60 seconds recommended).
    ///   - mode: Scan mode to execute (default: .quick).
    public func schedule(every interval: TimeInterval, mode: ScanMode = .quick, customPath: String? = nil) {
        timer?.cancel()
        self.interval = interval
        let timer = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))
        timer.schedule(deadline: .now() + interval, repeating: interval)
        timer.setEventHandler { [weak self] in
            Task {
                do {
                    let entries = PersistenceManager.shared.loadAllowlist()
                    let context = ScanContext(mode: mode,
                        allowlistedPaths: Set(entries.map(\.path).filter { !$0.isEmpty }),
                        allowlistedHashes: Set(entries.compactMap(\.sha256)), customPath: customPath)
                    let result = try await self?.coordinator.scan(context: context)
                    if let (session, findings) = result {
                        FileHandle.standardOutput.write(Data("Scheduled scan completed. Session ID: \(session.sessionId.uuidString), Findings: \(findings.count)\n".utf8))
                    }
                } catch {
                    FileHandle.standardOutput.write(Data("Scheduled scan failed: \(error)\n".utf8))
                }
            }
        }
        timer.resume()
        self.timer = timer
    }

    /// Cancel the scheduled scan.
    public func cancel() {
        timer?.cancel()
        timer = nil
    }

    /// Write a LaunchAgent plist file for this scheduler.
    /// - Parameter plistPath: Full path to the LaunchAgent plist file.
    /// - Throws: If file creation or write fails.
    public func writeLaunchAgent(plistPath: String, executablePath: String = Bundle.main.executableURL?.path ?? "/usr/local/bin/MacGuardProCLI") throws {
        let plistURL = URL(filePath: plistPath)
        let plistDir = plistURL.deletingLastPathComponent()
        let fileManager = FileManager.default

        let logPath = fileManager.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("MacGuardPro/scan.log").path
        let launchAgent = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0">
        <dict>
            <key>Label</key><string>com.macguardpro.scanscheduler</string>
            <key>ProgramArguments</key><array><string>\(executablePath)</string><string>scan</string></array>
            <key>StartCalendarInterval</key><dict><key>Hour</key><integer>2</integer><key>Minute</key><integer>0</integer></dict>
            <key>RunAtLoad</key><false/>
            <key>KeepAlive</key><false/>
            <key>StandardOutPath</key><string>\(logPath)</string>
            <key>StandardErrorPath</key><string>\(logPath)</string>
        </dict>
        </plist>
        """

        try fileManager.createDirectory(at: plistDir, withIntermediateDirectories: true)
        let launchAgentData = Data(launchAgent.utf8)
        try launchAgentData.write(to: plistURL, options: .atomic)
    }
}