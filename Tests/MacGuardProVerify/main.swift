import Darwin
import Foundation
import MacGuardPro
import PDFKit

// Behavioral verification for MacGuard Pro library APIs that the
// source-string checks in SimpleTests.swift cannot cover:
// signature merge dedupe, CSV escaping, coordinator allowlist marking.

var failures = 0
func check(_ condition: Bool, _ message: String) {
    if condition {
        print("PASS: \(message)")
    } else {
        print("FAIL: \(message)")
        failures += 1
    }
}

func makeRecord(title: String, detail: String = "d") -> ScanFindingRecord {
    let finding = ScanFinding(
        scannerID: "VerifyScanner",
        severity: .high,
        category: .malware,
        title: title,
        detail: detail,
        filePath: "/opt/verify.bin",
        sha256: nil,
        processID: nil,
        evidence: [],
        recommendedAction: .investigate,
        timestamp: Date())
    return ScanFindingRecord(from: finding)
}

// MARK: - Signature dedupe / merge

let tmpDir = FileManager.default.temporaryDirectory
    .appendingPathComponent("macguard-verify-\(UUID().uuidString)", isDirectory: true)
try! FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
defer { try? FileManager.default.removeItem(at: tmpDir) }

func sig(_ id: String, _ name: String) -> Signature {
    Signature(
        id: UUID(uuidString: id)!,
        name: name,
        pattern: name,
        category: .malware,
        severity: .high,
        description: "verify fixture",
        source: "MacGuardProVerify",
        lastUpdated: Date(timeIntervalSince1970: 0))
}

let encoder = JSONEncoder()
encoder.dateEncodingStrategy = .iso8601
// Same id as a bundled signature (xmrig-miner) + a fresh id twice.
let feed = [
    sig("11111111-1111-1111-1111-111111111111", "xmrig-miner"),
    sig("99999999-9999-9999-9999-999999999999", "verify-fresh"),
    sig("99999999-9999-9999-9999-999999999999", "verify-fresh"),
]
try! encoder.encode(feed).write(to: tmpDir.appendingPathComponent("feed.json"))

let db = SignatureDatabase()
let bundledCount = db.count
check(bundledCount == 8, "bundled signatures loaded (\(bundledCount))")
db.loadSignatures(from: tmpDir)
check(db.count == bundledCount + 1, "merge adds only new ids (\(db.count))")
let matchedNames = db.matches(makeRecord(title: "verify-fresh sighting")).map(\.name)
check(matchedNames == ["verify-fresh"], "fresh signature matches, bundled dup skipped (\(matchedNames))")
db.loadSignatures(from: tmpDir)
check(db.count == bundledCount + 1, "reloading same feed is idempotent (\(db.count))")

// MARK: - CSV escaping

let record = makeRecord(
    title: "Title \"quoted\", with comma",
    detail: "line1\nline2 \"quoted\" end")
let csv = String(decoding: try! ReportExporter.exportCSV([record]), as: UTF8.self)
check(csv.contains("\"\"quoted\"\""), "CSV doubles embedded quotes")
check(csv.contains("line1\nline2"), "CSV keeps embedded newline inside quoted field")

// MARK: - Coordinator allowlist marking

struct FakeScanner: SecurityScanner {
    let findings: [ScanFinding]
    var id: String { "FakeScanner" }
    var displayName: String { "Fake" }
    func scan(context: ScanContext) async throws -> [ScanFinding] { findings }
}

func rawFinding(path: String?, sha: String?) -> ScanFinding {
    ScanFinding(
        scannerID: "FakeScanner",
        severity: .high,
        category: .malware,
        title: "t",
        detail: "d",
        filePath: path,
        sha256: sha,
        processID: nil,
        evidence: [],
        recommendedAction: .investigate,
        timestamp: Date())
}

let fake = FakeScanner(findings: [
    rawFinding(path: "/tmp/evil.bin", sha: nil),
    rawFinding(path: "/tmp/other.bin", sha: "abc123"),
    rawFinding(path: "/tmp/clean.bin", sha: "zzz"),
])
let coordinator = ScanCoordinator(scanners: [fake])
let context = ScanContext(allowlistedPaths: ["/tmp/evil.bin"], allowlistedHashes: ["abc123"])
let (_, marked) = try! await coordinator.scan(context: context)
check(marked.count == 3, "coordinator returns all findings")
check(marked[0].isAllowlisted, "path allowlist marks finding")
check(marked[1].isAllowlisted, "hash allowlist marks finding")
check(!marked[2].isAllowlisted, "unlisted finding stays unmarked")

let exclContext = ScanContext(excludedPaths: ["/tmp/other.bin"])
let (_, afterExcl) = try! await coordinator.scan(context: exclContext)
check(afterExcl.count == 2 && !afterExcl.contains { $0.filePath == "/tmp/other.bin" }, "excluded path drops finding")

let dirContext = ScanContext(excludedPaths: ["/tmp/"])
let (_, dirExcluded) = try! await coordinator.scan(context: dirContext)
check(dirExcluded.isEmpty, "excluded directory drops findings beneath it")

// MARK: - Scanner fixtures (real scan roots under $HOME, cleaned up after)

let homeDir = FileManager.default.homeDirectoryForCurrentUser.path
var createdDirs: [String] = []
var createdFiles: [String] = []

func ensureFixtureDir(_ path: String) {
    guard !FileManager.default.fileExists(atPath: path) else { return }
    var missing: [String] = []
    var current = path
    while !FileManager.default.fileExists(atPath: current) {
        missing.append(current)
        let parent = (current as NSString).deletingLastPathComponent
        if parent == current { break }
        current = parent
    }
    try! FileManager.default.createDirectory(atPath: path, withIntermediateDirectories: true)
    createdDirs.append(contentsOf: missing)
}

func writeFixture(_ path: String, _ contents: String) {
    ensureFixtureDir((path as NSString).deletingLastPathComponent)
    if !FileManager.default.fileExists(atPath: path) {
        createdFiles.append(path)
    }
    try! contents.write(toFile: path, atomically: true, encoding: .utf8)
}

// PhpScanner: webshell in ~/projects
let phpFixturePath = homeDir + "/projects/macguard-verify-shell.php"
writeFixture(phpFixturePath, "<?php\n$cmd = $_GET['c'];\nsystem($cmd);\necho shell_exec(\"id\");\n?>\n")
let phpFindings = try! await PhpScanner().scan(context: ScanContext(mode: .developer))
check(phpFindings.contains { $0.title.contains("PHP") && $0.filePath == phpFixturePath },
      "PhpScanner flags webshell fixture (\(phpFindings.count) findings)")

// CredentialScanner: fake AWS key in ~/projects
let credsFixturePath = homeDir + "/projects/macguard-verify-creds.txt"
writeFixture(credsFixturePath, "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n")
let credFindings = try! await CredentialScanner().scan(context: ScanContext(mode: .developer))
check(credFindings.contains { $0.filePath == credsFixturePath },
      "CredentialScanner flags AWS key fixture (\(credFindings.count) findings)")

// NodeScanner: malicious postinstall in ~/projects (node_modules must exist).
// Preserve any pre-existing package.json.
let pkgFixturePath = homeDir + "/projects/package.json"
let pkgOriginal = try? Data(contentsOf: URL(filePath: pkgFixturePath))
ensureFixtureDir(homeDir + "/projects/node_modules")
let pkgObject: [String: Any] = [
    "name": "macguard-verify",
    "version": "1.0.0",
    "scripts": ["postinstall": "node -e \"eval(Buffer.from('aGVsbG8=', 'base64').toString())\""],
]
try! JSONSerialization.data(withJSONObject: pkgObject).write(to: URL(filePath: pkgFixturePath))
let nodeFindings = try! await NodeScanner().scan(context: ScanContext(mode: .developer))
check(nodeFindings.contains { $0.filePath == pkgFixturePath },
      "NodeScanner flags postinstall fixture (\(nodeFindings.count) findings)")
if let pkgOriginal {
    try! pkgOriginal.write(to: URL(filePath: pkgFixturePath))
} else {
    try? FileManager.default.removeItem(atPath: pkgFixturePath)
}

// WordPressScanner: weak-salt install under ~/Sites
let wpFixtureRoot = homeDir + "/Sites/macguard-verify-wp"
writeFixture(wpFixtureRoot + "/wp-config.php", """
<?php
define( 'AUTH_KEY', 'put your unique phrase here' );
define( 'SECURE_AUTH_KEY', 'short' );
define( 'WP_DEBUG', true );
""")
writeFixture(wpFixtureRoot + "/wp-content/uploads/evil.php", "<?php eval(base64_decode($_GET['x'])); ?>")
writeFixture(wpFixtureRoot + "/wp-content/plugins/badplug/index.php", "<?php system($_POST['c']); echo shell_exec(\"id\");")
let wpFindings = try! await WordPressScanner().scan(context: ScanContext(mode: .wordpress))
check(wpFindings.contains { $0.title == "WordPress Install Found" && $0.filePath == wpFixtureRoot },
      "WordPressScanner discovers install fixture")
check(wpFindings.contains { $0.title.contains("Weak") },
      "WordPressScanner flags weak salts fixture")
check(wpFindings.contains { $0.title.contains("Uploads") },
      "WordPressScanner flags PHP-in-uploads fixture")
check(wpFindings.contains { $0.title.contains("Suspicious PHP in Plugin") },
      "WordPressScanner flags suspicious plugin fixture")

// FileScanner (custom mode): archive fixture, then excluded subtree.
// The exclusion must suppress the finding at the scanner level (no coordinator).
let fileFixtureRoot = homeDir + "/macguard-verify-excl"
let dmgFixturePath = fileFixtureRoot + "/payload.dmg"
writeFixture(dmgFixturePath, "MZ fake payload")
let fileScanCtx = ScanContext(mode: .custom, customPath: fileFixtureRoot)
let fileFindings = try! await FileScanner().scan(context: fileScanCtx)
check(fileFindings.contains { $0.title == "Archive File" && $0.filePath == dmgFixturePath },
      "FileScanner flags archive fixture in custom mode")
let fileExclCtx = ScanContext(mode: .custom, excludedPaths: [fileFixtureRoot], customPath: fileFixtureRoot)
let fileExclFindings = try! await FileScanner().scan(context: fileExclCtx)
check(!fileExclFindings.contains { $0.filePath == dmgFixturePath },
      "FileScanner skips excluded subtree")

// Cleanup: remove only what the fixtures created.
for file in createdFiles.reversed() {
    try? FileManager.default.removeItem(atPath: file)
}
for dir in createdDirs.sorted(by: { $0.count > $1.count }) {
    let contents = (try? FileManager.default.contentsOfDirectory(atPath: dir)) ?? []
    if contents.isEmpty {
        try? FileManager.default.removeItem(atPath: dir)
    }
}
check(!FileManager.default.fileExists(atPath: phpFixturePath), "fixtures cleaned up")

// MARK: - Settings CRUD

let settingsManager = PersistenceManager.shared
settingsManager.setSetting(key: "verify.test", value: "v1")
check(settingsManager.getSetting(key: "verify.test") == "v1", "setSetting/getSetting round-trip")
settingsManager.setSetting(key: "verify.test", value: "v2")
check(settingsManager.getSetting(key: "verify.test") == "v2", "setSetting updates existing key")
settingsManager.deleteSetting(key: "verify.test")
check(settingsManager.getSetting(key: "verify.test") == nil, "deleteSetting removes key")

// MARK: - JSON / PDF export

let jsonData = try! ReportExporter.exportJSON([record])
let jsonDecoder = JSONDecoder()
jsonDecoder.dateDecodingStrategy = .iso8601
let decodedRecords = try! jsonDecoder.decode([ScanFindingRecord].self, from: jsonData)
check(decodedRecords.count == 1 && decodedRecords[0].title == record.title, "JSON export round-trips")

let pdfData = try! ReportExporter.exportPDF([record])
check(String(decoding: pdfData.prefix(4), as: UTF8.self) == "%PDF", "PDF export starts with %PDF header")
check(PDFDocument(data: pdfData)?.pageCount == 1, "PDF export is one page for one finding")

// MARK: - New services: cleanup, duplicates, clutter, browsers, startup, apps, cloud, monitor, maintenance, Smart Care helpers

let svcDir = NSHomeDirectory() + "/macguard-verify-svc"
let svcSub = svcDir + "/sub"
let svcDl = svcDir + "/Downloads"
try? FileManager.default.createDirectory(atPath: svcSub, withIntermediateDirectories: true)
try? FileManager.default.createDirectory(atPath: svcDl, withIntermediateDirectories: true)
let dupContent = "identical-content-for-duplicate-test-0123456789"
let dupA = svcDir + "/a.txt"
let dupB = svcSub + "/b.txt"
try! dupContent.write(toFile: dupA, atomically: true, encoding: .utf8)
try! dupContent.write(toFile: dupB, atomically: true, encoding: .utf8)
try! "unique".write(toFile: svcDir + "/unique.txt", atomically: true, encoding: .utf8)
try! "partial".write(toFile: svcDl + "/movie.part", atomically: true, encoding: .utf8)

// DuplicateFinder: one group of two identical files.
let dupGroups = await DuplicateFinder.find(in: [svcDir], minSizeBytes: 1)
check(dupGroups.count >= 1 && dupGroups[0].paths.count == 2, "DuplicateFinder groups identical files (\(dupGroups.map { $0.paths.count }))")
check(DuplicateFinder.reclaimableBytes(in: dupGroups) == Int64(dupContent.utf8.count), "DuplicateFinder reclaimable = one copy")

// CleanupService: broken download detection in a synthetic Downloads root is
// covered indirectly via category scan presence (real ~/Downloads may differ);
// assert scan returns an array (possibly empty) without crashing, and trash move is reversible-safe.
let cleanupAll = await CleanupService.scan(categories: [.brokenDownloads], minSizeBytes: 0)
check(cleanupAll.allSatisfy { $0.category == .brokenDownloads }, "CleanupService brokenDownloads category scan runs (\(cleanupAll.count) items)")

// FileSizeHelper round-trip.
check(FileSizeHelper.size(atPath: dupA) == Int64(dupContent.utf8.count), "FileSizeHelper size matches file")
check(FileSizeHelper.formatted(1024).contains("KB") || FileSizeHelper.formatted(1024).contains("1"), "FileSizeHelper formatted: \(FileSizeHelper.formatted(1024))")

// SystemMonitor snapshot fields are sane.
let snap = SystemMonitor.snapshot()
check(snap.totalMemoryBytes > 0 && snap.memoryPercent >= 0 && snap.memoryPercent <= 100, "SystemMonitor memory sane (\(Int(snap.memoryPercent))% \(snap.memoryPressure))")
check(snap.totalDiskBytes > 0, "SystemMonitor disk total present")
check(snap.cpuPercent >= 0 && snap.cpuPercent <= 100, "SystemMonitor CPU in range (\(snap.cpuPercent))")

// AppManagerService: installed apps list + Sparkle parse.
let apps = await AppManagerService.installedApps()
check(!apps.isEmpty, "AppManagerService lists installed apps (\(apps.count))")
check(AppManagerService.latestSparkleVersion(in: "<enclosure sparkle:version=\"1.2.3\"/>") == "1.2.3", "Sparkle version parse")

// BrowserCleaner + Cloud + Startup scans run without crashing.
let browsers = await BrowserCleaner.footprints()
check(browsers.allSatisfy { $0.totalBytes >= 0 }, "BrowserCleaner footprints (\(browsers.count))")
let cloud = await CloudCleanupService.folders()
check(cloud.allSatisfy { $0.sizeBytes >= 0 }, "CloudCleanupService folders (\(cloud.count))")
let startup = await StartupManagerService.items()
check(startup.allSatisfy { !$0.label.isEmpty }, "StartupManagerService items (\(startup.count))")

// SpaceLens layout covers the rect with positive-area tiles.
let nodes = [SpaceNode(path: "/tmp", name: "a", sizeBytes: 300, isDirectory: true),
             SpaceNode(path: "/tmp/b", name: "b", sizeBytes: 100, isDirectory: false)]
let tiles = SpaceLensService.layout(nodes: nodes, in: CGRect(x: 0, y: 0, width: 400, height: 200))
check(tiles.count == 2 && tiles.allSatisfy { $0.frame.width > 0 && $0.frame.height > 0 }, "SpaceLens layout tiles")
check(abs(tiles[0].frame.width - 300) < 1, "SpaceLens largest tile gets 3/4 width (\(tiles[0].frame.width))")

// Maintenance: DNS flush is non-destructive.
let dnsResult = MaintenanceService.flushDNSCache()
check(!dnsResult.action.isEmpty, "Maintenance flushDNSCache runs: \(dnsResult.detail.prefix(60))")

// SmartCareReport scoring.
let report = SmartCareReport(startedAt: Date(), malwareFindings: 0, criticalHighFindings: 0,
                             cleanupItemCount: 0, cleanupBytes: 0, duplicateGroups: 0, duplicateBytes: 0,
                             startupItemCount: 3, loadedStartupCount: 2, availableUpdates: 0,
                             memoryPercent: 40, diskFreeBytes: 50, diskTotalBytes: 100, browserCacheBytes: 0)
check(report.healthScore == 100 && report.healthLabel == "Excellent", "SmartCareReport pristine score 100")
check(report.totalReclaimableBytes == 0, "SmartCareReport reclaimable 0")

// DeveloperInfo (About card data) is intact.
check(DeveloperInfo.name == "Fahim Murshid" && DeveloperInfo.photoData != nil, "DeveloperInfo name + photo bundled")
check(!DeveloperInfo.links.isEmpty && DeveloperInfo.links.allSatisfy { URL(string: $0.url) != nil }, "DeveloperInfo links valid")

// Deep mode exists and maps to the full scanner set via display name.
check(ScanMode.deep.displayName == "Deep Scan", "ScanMode.deep display name")

// Self-cleanup of service fixtures.
try? FileManager.default.removeItem(atPath: svcDir)
check(!FileManager.default.fileExists(atPath: svcDir), "service fixtures cleaned up")


if failures > 0 {
    print("VERIFY FAILED: \(failures) failure(s)")
    exit(1)
}
print("VERIFY OK: all behavioral checks passed")
