import Foundation
import CryptoKit

public class PersistenceManager {
    public static let shared = PersistenceManager()

    private let documentsURL: URL
    private let queue = DispatchQueue(label: "com.macguardpro.persistence", qos: .utility)

    private init() {
        let urls = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)
        let appSupport = urls[0].appendingPathComponent("MacGuardPro", isDirectory: true)
        try? FileManager.default.createDirectory(at: appSupport, withIntermediateDirectories: true)
        self.documentsURL = appSupport
    }

    // MARK: - File URLs

    private var findingsURL: URL {
        documentsURL.appendingPathComponent("findings.json")
    }

    private var quarantineURL: URL {
        documentsURL.appendingPathComponent("quarantine.json")
    }

    private var sessionsURL: URL {
        documentsURL.appendingPathComponent("sessions.json")
    }

    private var allowlistURL: URL {
        documentsURL.appendingPathComponent("allowlist.json")
    }

    private var settingsURL: URL {
        documentsURL.appendingPathComponent("settings.json")
    }

    // MARK: - Generic Helpers

    private func loadJSON<T: Codable>(from url: URL) -> T? {
        queue.sync {
            guard FileManager.default.fileExists(atPath: url.path) else { return nil }
            do {
                let data = try Data(contentsOf: url)
                let decoder = JSONDecoder()
                decoder.dateDecodingStrategy = .iso8601
                return try decoder.decode(T.self, from: data)
            } catch {
                print("PersistenceManager: Failed to load from \(url): \(error)")
                return nil
            }
        }
    }

    private func saveJSON<T: Codable>(_ value: T, to url: URL) {
        // Synchronous on purpose: the serial queue write must be durable before
        // short-lived CLI invocations exit (async writes were silently lost when
        // the process terminated before the background block ran).
        queue.sync {
            do {
                let encoder = JSONEncoder()
                encoder.dateEncodingStrategy = .iso8601
                encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
                let data = try encoder.encode(value)
                try data.write(to: url, options: .atomic)
            } catch {
                print("PersistenceManager: Failed to save to \(url): \(error)")
            }
        }
    }

    // MARK: - Scan Findings

    public func loadFindings() -> [ScanFindingRecord] {
        loadJSON(from: findingsURL) ?? []
    }

    public func saveFindings(_ findings: [ScanFindingRecord]) {
        saveJSON(findings, to: findingsURL)
    }

    public func addFinding(_ finding: ScanFindingRecord) {
        var findings = loadFindings()
        findings.append(finding)
        saveFindings(findings)
    }

    public func updateFinding(_ finding: ScanFindingRecord) {
        var findings = loadFindings()
        if let index = findings.firstIndex(where: { $0.id == finding.id }) {
            findings[index] = finding
            saveFindings(findings)
        }
    }

    public func deleteFinding(id: UUID) {
        var findings = loadFindings()
        findings.removeAll { $0.id == id }
        saveFindings(findings)
    }

    // MARK: - Quarantine

    public func loadQuarantine() -> [QuarantineRecord] {
        loadJSON(from: quarantineURL) ?? []
    }

    public func saveQuarantine(_ records: [QuarantineRecord]) {
        saveJSON(records, to: quarantineURL)
    }

    public func addQuarantine(_ record: QuarantineRecord) {
        var records = loadQuarantine()
        records.append(record)
        saveQuarantine(records)
    }

    public func updateQuarantine(_ record: QuarantineRecord) {
        var records = loadQuarantine()
        if let index = records.firstIndex(where: { $0.id == record.id }) {
            records[index] = record
            saveQuarantine(records)
        }
    }

    public func deleteQuarantine(id: UUID) {
        var records = loadQuarantine()
        records.removeAll { $0.id == id }
        saveQuarantine(records)
    }

    // MARK: - Quarantine operations

    private func sha256OfFile(_ path: String) throws -> String? {
        let fileURL = URL(filePath: path)
        let data = try Data(contentsOf: fileURL)
        let digest = SHA256.hash(data: data)
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    public func quarantineFile(at path: String, reason: String) -> Bool {
        // Move file to quarantine directory
        let quarantineDirectory = documentsURL.appendingPathComponent("quarantined", isDirectory: true)
        try? FileManager.default.createDirectory(at: quarantineDirectory, withIntermediateDirectories: true)

        let fileURL = URL(filePath: path)
        let quarantinePath = quarantineDirectory.appendingPathComponent(fileURL.lastPathComponent)

        // Hash BEFORE moving (after the move the original path no longer exists)
        let hash = try? sha256OfFile(path)

        // Move the file
        do {
            try FileManager.default.moveItem(at: fileURL, to: quarantinePath)

            // Record in quarantine - using the init from SwiftDataModels.swift
            let record = QuarantineRecord(
                originalPath: path,
                quarantinePath: quarantinePath.path,
                sha256: hash,
                detectionReason: reason
            )
            addQuarantine(record)
            return true
        } catch {
            print("PersistenceManager: Failed to quarantine \(path): \(error)")
            return false
        }
    }

    public func restoreQuarantine(id: UUID) -> Bool {
        let records = loadQuarantine()
        guard let record = records.first(where: { $0.id == id }) else { return false }

        let quarantinePath = URL(filePath: record.quarantinePath)
        let originalPath = record.originalPath ?? ""

        do {
            try FileManager.default.moveItem(at: quarantinePath, to: URL(filePath: originalPath))
            deleteQuarantine(id: id)
            return true
        } catch {
            print("PersistenceManager: Failed to restore \(record.quarantinePath): \(error)")
            return false
        }
    }

    public func deleteQuarantineItem(id: UUID) -> Bool {
        let records = loadQuarantine()
        guard let record = records.first(where: { $0.id == id }) else { return false }

        let quarantinePath = URL(filePath: record.quarantinePath)

        do {
            try FileManager.default.removeItem(at: quarantinePath)
            deleteQuarantine(id: id)
            return true
        } catch {
            print("PersistenceManager: Failed to delete \(record.quarantinePath): \(error)")
            return false
        }
    }

    // MARK: - Scan Sessions

    public func loadSessions() -> [ScanSession] {
        loadJSON(from: sessionsURL) ?? []
    }

    public func saveSessions(_ sessions: [ScanSession]) {
        saveJSON(sessions, to: sessionsURL)
    }

    public func addSession(_ session: ScanSession) {
        var sessions = loadSessions()
        sessions.append(session)
        saveSessions(sessions)
    }

    public func updateSession(_ session: ScanSession) {
        var sessions = loadSessions()
        if let index = sessions.firstIndex(where: { $0.sessionId == session.sessionId }) {
            sessions[index] = session
            saveSessions(sessions)
        }
    }

    // MARK: - Allowlist

    public func loadAllowlist() -> [AllowlistEntry] {
        loadJSON(from: allowlistURL) ?? []
    }

    public func saveAllowlist(_ entries: [AllowlistEntry]) {
        saveJSON(entries, to: allowlistURL)
    }

    public func addToAllowlist(_ entry: AllowlistEntry) {
        var entries = loadAllowlist()
        entries.append(entry)
        saveAllowlist(entries)
    }

    public func removeFromAllowlist(id: UUID) {
        var entries = loadAllowlist()
        entries.removeAll { $0.id == id }
        saveAllowlist(entries)
    }

    public func isAllowlistedHash(_ sha256: String) -> Bool {
        loadAllowlist().contains { $0.sha256?.lowercased() == sha256.lowercased() }
    }
    
    public func isAllowlisted(path: String) -> Bool {
        let entries = loadAllowlist()
        return entries.contains { $0.path == path }
    }

    // MARK: - Settings

    public func loadSettings() -> [AppSettings] {
        loadJSON(from: settingsURL) ?? []
    }

    public func saveSettings(_ settings: [AppSettings]) {
        saveJSON(settings, to: settingsURL)
    }

    public func getSetting(key: String) -> String? {
        let settings = loadSettings()
        return settings.first { $0.key == key }?.value
    }

    public func setSetting(key: String, value: String) {
        var settings = loadSettings()
        if let index = settings.firstIndex(where: { $0.key == key }) {
            settings[index].value = value
            settings[index].updatedAt = Date()
        } else {
            settings.append(AppSettings(key: key, value: value))
        }
        saveSettings(settings)
    }
    
    public func deleteSetting(key: String) {
        var settings = loadSettings()
        settings.removeAll { $0.key == key }
        saveSettings(settings)
    }
}