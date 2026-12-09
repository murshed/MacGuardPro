import AppKit
import Foundation
import PDFKit

/// Export formats for scan findings
public enum ExportFormat {
    case json
    case csv
    case pdf
}

/// Export a collection of ScanFinding records to data
public struct ReportExporter {
    
    /// Export findings as JSON data
    /// - Parameter findings: The findings to export
    /// - Returns: JSON-encoded data
    public static func exportJSON(_ findings: [ScanFindingRecord]) throws -> Data {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        return try encoder.encode(findings)
    }
    
    /// Export findings as CSV data
    /// - Parameter findings: The findings to export
    /// - Returns: CSV-encoded data
    public static func exportCSV(_ findings: [ScanFindingRecord]) throws -> Data {
        // Header row
        var csvLines: [String] = [
            "id,scannerID,severity,category,title,detail,filePath,sha256,processID,evidence,recommendedAction,timestamp,isAllowlisted"
        ]
        
        // Data rows: every field quoted per RFC 4180, embedded quotes doubled.
        func csv(_ value: String) -> String {
            "\"" + value.replacingOccurrences(of: "\"", with: "\"\"") + "\""
        }
        for finding in findings {
            let fields: [String] = [
                csv(finding.id.uuidString),
                csv(finding.scannerID),
                csv(finding.severity.rawValue),
                csv(finding.category.rawValue),
                csv(finding.title),
                csv(finding.detail),
                csv(finding.filePath ?? ""),
                csv(finding.sha256 ?? ""),
                finding.processID.map { String($0) } ?? "",
                csv(finding.evidence.joined(separator: ";")),
                csv(finding.recommendedAction.rawValue),
                csv(finding.timestamp.formatted()),
                finding.isAllowlisted ? "true" : "false",
            ]
            csvLines.append(fields.joined(separator: ","))
        }
        
        return csvLines.joined(separator: "\n").data(using: .utf8)!
    }
    
    public enum ExportError: Error {
        case pdfContextCreationFailed
    }
    
    /// Export findings as a graphical PDF report (PDFKit).
    ///
    /// Layout: title band + per-severity count chips on page 1, then
    /// finding blocks (severity chip, title, meta line, wrapped detail,
    /// path/SHA lines, evidence) paginated with footers. Findings are
    /// ordered most-severe first (severity sortOrder ascending).
    /// - Parameter findings: The findings to include.
    /// - Returns: PDF-encoded data beginning with "%PDF".
    public static func exportPDF(_ findings: [ScanFindingRecord]) throws -> Data {
        let sorted = findings.sorted { $0.severity.sortOrder < $1.severity.sortOrder }
        let severityCounts = Dictionary(grouping: sorted, by: \.severity).mapValues { $0.count }
        let slices = paginate(sorted)
        
        let document = PDFDocument()
        for (index, slice) in slices.enumerated() {
            let page = GraphicalReportPage(
                findings: slice,
                isFirstPage: index == 0,
                pageNumber: index + 1,
                pageCount: slices.count,
                totalCount: sorted.count,
                severityCounts: severityCounts)
            document.insert(page, at: index)
        }
        guard let data = document.dataRepresentation() else {
            throw ExportError.pdfContextCreationFailed
        }
        return data
    }
    
    // MARK: - Graphical PDF layout
    
    private static let pageWidth: CGFloat = 612
    private static let pageHeight: CGFloat = 792
    private static let pageMargin: CGFloat = 40
    private static let contentTop: CGFloat = 752
    private static let firstPageContentTop: CGFloat = 656
    private static let contentBottom: CGFloat = 48
    
    private static func paginate(_ findings: [ScanFindingRecord]) -> [[ScanFindingRecord]] {
        var pages: [[ScanFindingRecord]] = []
        var current: [ScanFindingRecord] = []
        var y = firstPageContentTop
        for finding in findings {
            let h = blockHeight(finding)
            if y - h < contentBottom, !current.isEmpty {
                pages.append(current)
                current = []
                y = contentTop
            }
            current.append(finding)
            y -= h
        }
        pages.append(current)
        return pages
    }
    
    private static func blockHeight(_ finding: ScanFindingRecord) -> CGFloat {
        var h = max(CGFloat(18), textHeight(titleAttr(finding.title), width: contentWidth - 72))
        h += 2 + textHeight(metaAttr(finding), width: contentWidth)
        h += 2 + textHeight(detailAttr(finding.detail), width: contentWidth)
        if let path = finding.filePath {
            h += 2 + textHeight(pathAttr(path), width: contentWidth)
        }
        if let sha = finding.sha256 {
            h += 2 + textHeight(pathAttr("SHA-256: \(sha)"), width: contentWidth)
        }
        if !finding.evidence.isEmpty {
            h += 2 + textHeight(evidenceAttr(finding.evidence), width: contentWidth)
        }
        h += 14
        return h
    }
    
    private static var contentWidth: CGFloat { pageWidth - pageMargin * 2 }
    
    private static func textHeight(_ attr: NSAttributedString, width: CGFloat) -> CGFloat {
        attr.boundingRect(
            with: CGSize(width: width, height: .greatestFiniteMagnitude),
            options: [.usesLineFragmentOrigin, .usesFontLeading]).height
    }
    
    private static func attributed(_ text: String, font: NSFont, color: NSColor) -> NSAttributedString {
        NSAttributedString(string: text, attributes: [.font: font, .foregroundColor: color])
    }
    
    private static func titleAttr(_ title: String) -> NSAttributedString {
        attributed(title, font: .boldSystemFont(ofSize: 12.5), color: .labelColor)
    }
    
    private static func metaAttr(_ finding: ScanFindingRecord) -> NSAttributedString {
        var text = "\(finding.scannerID) · \(finding.category.rawValue) · recommended: \(finding.recommendedAction.rawValue)"
        if let pid = finding.processID { text += " · PID \(pid)" }
        if finding.isAllowlisted { text += " · allowlisted" }
        return attributed(text, font: .systemFont(ofSize: 10), color: .secondaryLabelColor)
    }
    
    private static func detailAttr(_ detail: String) -> NSAttributedString {
        attributed(detail, font: .systemFont(ofSize: 11), color: .labelColor)
    }
    
    private static func pathAttr(_ path: String) -> NSAttributedString {
        attributed(path, font: .monospacedSystemFont(ofSize: 9.5, weight: .regular), color: .secondaryLabelColor)
    }
    
    private static func evidenceAttr(_ evidence: [String]) -> NSAttributedString {
        attributed("Evidence: " + evidence.prefix(3).joined(separator: "; "),
                   font: .systemFont(ofSize: 10), color: .labelColor)
    }
    
    private static func severityColor(_ severity: ThreatSeverity) -> NSColor {
        switch severity {
        case .critical: return .systemRed
        case .high: return .systemOrange
        case .medium: return NSColor(calibratedRed: 0.82, green: 0.58, blue: 0.04, alpha: 1)
        case .low: return .systemBlue
        case .info: return .systemGray
        }
    }
    
    private static func drawPage(
        findings: [ScanFindingRecord],
        isFirstPage: Bool,
        pageNumber: Int,
        pageCount: Int,
        totalCount: Int,
        severityCounts: [ThreatSeverity: Int],
        in context: CGContext
    ) {
        let margin = pageMargin
        let width = contentWidth
        var y = contentTop
        
        if isFirstPage {
            context.setFillColor(NSColor(calibratedRed: 0.15, green: 0.17, blue: 0.22, alpha: 1).cgColor)
            context.fill(CGRect(x: margin, y: y - 52, width: width, height: 52))
            let title = attributed("MacGuard Pro — Security Scan Report",
                                   font: .boldSystemFont(ofSize: 19), color: .white)
            title.draw(at: CGPoint(x: margin + 16, y: y - 35))
            let generated = DateFormatter.localizedString(from: Date(), dateStyle: .medium, timeStyle: .short)
            let subtitle = attributed("Generated \(generated) · \(totalCount) finding(s)",
                                      font: .systemFont(ofSize: 11),
                                      color: NSColor.white.withAlphaComponent(0.75))
            subtitle.draw(at: CGPoint(x: margin + 16, y: y - 50))
            
            let chipY: CGFloat = y - 52 - 32
            var chipX = margin
            for severity in ThreatSeverity.allCases {
                let rect = CGRect(x: chipX, y: chipY, width: 100, height: 26)
                context.setFillColor(severityColor(severity).cgColor)
                context.addPath(CGPath(roundedRect: rect, cornerWidth: 7, cornerHeight: 7, transform: nil))
                context.fillPath()
                let label = attributed("\(severity.rawValue) · \(severityCounts[severity, default: 0])",
                                       font: .boldSystemFont(ofSize: 11), color: .white)
                let size = label.size()
                label.draw(at: CGPoint(x: rect.midX - size.width / 2, y: rect.midY - size.height / 2 + 1))
                chipX += 108
            }
            y = firstPageContentTop
            
            if findings.isEmpty {
                attributed("No findings detected.", font: .systemFont(ofSize: 12), color: .labelColor)
                    .draw(at: CGPoint(x: margin, y: y - 16))
            }
        }
        
        for finding in findings {
            let chipRect = CGRect(x: margin, y: y - 18, width: 62, height: 18)
            context.setFillColor(severityColor(finding.severity).cgColor)
            context.addPath(CGPath(roundedRect: chipRect, cornerWidth: 6, cornerHeight: 6, transform: nil))
            context.fillPath()
            let chipLabel = attributed(finding.severity.rawValue.uppercased(),
                                       font: .boldSystemFont(ofSize: 9), color: .white)
            let chipSize = chipLabel.size()
            chipLabel.draw(at: CGPoint(x: chipRect.midX - chipSize.width / 2,
                                       y: chipRect.midY - chipSize.height / 2 + 1))
            
            let titleH = textHeight(titleAttr(finding.title), width: width - 72)
            titleAttr(finding.title).draw(at: CGPoint(x: margin + 72, y: y - titleH))
            y -= max(18, titleH)
            
            let metaH = textHeight(metaAttr(finding), width: width)
            y -= 2
            metaAttr(finding).draw(at: CGPoint(x: margin, y: y - metaH))
            y -= metaH
            
            let detailH = textHeight(detailAttr(finding.detail), width: width)
            y -= 2
            detailAttr(finding.detail).draw(at: CGPoint(x: margin, y: y - detailH))
            y -= detailH
            
            if let path = finding.filePath {
                let h = textHeight(pathAttr(path), width: width)
                y -= 2
                pathAttr(path).draw(at: CGPoint(x: margin, y: y - h))
                y -= h
            }
            if let sha = finding.sha256 {
                let text = "SHA-256: \(sha)"
                let h = textHeight(pathAttr(text), width: width)
                y -= 2
                pathAttr(text).draw(at: CGPoint(x: margin, y: y - h))
                y -= h
            }
            
            if !finding.evidence.isEmpty {
                let h = textHeight(evidenceAttr(finding.evidence), width: width)
                y -= 2
                evidenceAttr(finding.evidence).draw(at: CGPoint(x: margin, y: y - h))
                y -= h
            }
            
            context.setStrokeColor(NSColor.separatorColor.withAlphaComponent(0.6).cgColor)
            context.setLineWidth(0.5)
            context.move(to: CGPoint(x: margin, y: y - 6))
            context.addLine(to: CGPoint(x: margin + width, y: y - 6))
            context.strokePath()
            y -= 14
        }
        
        let footerFont = NSFont.systemFont(ofSize: 9)
        attributed("MacGuard Pro · Security Scan Report", font: footerFont, color: .secondaryLabelColor)
            .draw(at: CGPoint(x: margin, y: 30))
        let pageAttr = attributed("Page \(pageNumber) of \(pageCount)", font: footerFont, color: .secondaryLabelColor)
        pageAttr.draw(at: CGPoint(x: pageWidth - margin - pageAttr.size().width, y: 30))
    }
    
    /// A single report page; rendering is delegated to the drawPage helper.
    private final class GraphicalReportPage: PDFPage {
        private let findings: [ScanFindingRecord]
        private let isFirstPage: Bool
        private let pageNumber: Int
        private let pageCount: Int
        private let totalCount: Int
        private let severityCounts: [ThreatSeverity: Int]
        
        init(findings: [ScanFindingRecord], isFirstPage: Bool, pageNumber: Int, pageCount: Int,
             totalCount: Int, severityCounts: [ThreatSeverity: Int]) {
            self.findings = findings
            self.isFirstPage = isFirstPage
            self.pageNumber = pageNumber
            self.pageCount = pageCount
            self.totalCount = totalCount
            self.severityCounts = severityCounts
            super.init()
        }
        
        override func bounds(for box: PDFDisplayBox) -> CGRect {
            CGRect(x: 0, y: 0, width: ReportExporter.pageWidth, height: ReportExporter.pageHeight)
        }
        
        override func draw(with box: PDFDisplayBox, to context: CGContext) {
            super.draw(with: box, to: context)
            ReportExporter.drawPage(
                findings: findings,
                isFirstPage: isFirstPage,
                pageNumber: pageNumber,
                pageCount: pageCount,
                totalCount: totalCount,
                severityCounts: severityCounts,
                in: context)
        }
    }
    

    /// Export findings with specified format
    /// - Parameter findings: The findings to export
    /// - Parameter format: The export format
    /// - Returns: Exported data
    public static func export(_ findings: [ScanFindingRecord], format: ExportFormat) throws -> Data {
        switch format {
        case .json:
            return try exportJSON(findings)
        case .csv:
            return try exportCSV(findings)
        case .pdf:
            return try exportPDF(findings)
        }
    }
}



// MARK: - Date Formatting Extension

private extension DateFormatter {
    static let iso8601withFraction: DateFormatter = {
        let formatter = DateFormatter()
        formatter.calendar = Calendar(identifier: .iso8601)
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        formatter.dateFormat = "yyyy-MM-dd'T'HH:mm:ss.SSSXXXXX"
        return formatter
    }()
}