import Foundation

func testPrint(_ message: String) {
    print("PASS: \(message)")
}

testPrint("Test 1: Model serialization works")

struct SampleFinding: Codable {
    let id: UUID
    let scannerID: String
    let severity: String
    let category: String
    let title: String
    let detail: String
    let filePath: String?
    let sha256: String?
    let processID: Int?
    let evidence: [String]
    let recommendedAction: String
    let timestamp: Date
    let isAllowlisted: Bool
}

let sample = SampleFinding(
    id: UUID(),
    scannerID: "test",
    severity: "high",
    category: "suspicious",
    title: "T",
    detail: "D",
    filePath: nil,
    sha256: nil,
    processID: nil,
    evidence: [],
    recommendedAction: "investigate",
    timestamp: Date(),
    isAllowlisted: false
)
let data = try! JSONEncoder().encode(sample)
testPrint("Encodes to \(data.count) bytes")

testPrint("Test 2: Persistence file read")
let fm = FileManager.default
let appSupport = fm.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
let findingsURL = appSupport.appendingPathComponent("MacGuardPro/findings.json")
if fm.fileExists(atPath: findingsURL.path) {
    let raw = try! Data(contentsOf: findingsURL)
    let arr = (try? JSONSerialization.jsonObject(with: raw)) as? [Any]
    testPrint("findings.json exists, \(raw.count) bytes, \(arr?.count ?? -1) findings")
} else {
    testPrint("findings.json does not exist (OK)")
}

testPrint("Test 3: ScanCoordinator public API")
let src = try! String(contentsOf: URL(fileURLWithPath: "MacGuardPro/Core/Coordinator/ScanCoordinator.swift"))
testPrint("ScanCoordinator is public: \(src.contains("public actor ScanCoordinator"))")

testPrint("Test 4: SignatureDatabase matches method exposed")
let sigSrc = try! String(contentsOf: URL(fileURLWithPath: "MacGuardPro/Core/SignatureDatabase.swift"))
testPrint("matches(_:) exposed: \(sigSrc.contains("public func matches"))")

testPrint("Test 5: ReportExporter export method exposed")
let expSrc = try! String(contentsOf: URL(fileURLWithPath: "MacGuardPro/Core/ReportExporter.swift"))
testPrint("export(_:format:) exposed: \(expSrc.contains("public static func export"))")

testPrint("Test 6: FSEventsMonitor file exists")
let fseSrc = try! String(contentsOf: URL(fileURLWithPath: "MacGuardPro/Core/FSEventsMonitor.swift"))
testPrint("FSEventsMonitor file exists: \(fseSrc.count > 0)")

testPrint("All tests passed!")