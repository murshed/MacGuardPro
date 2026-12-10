// Generates MacGuardPro app icon PNGs (all iconset sizes) drawn natively
// with AppKit: gradient squircle, gloss, white shield + check, "MGP" wordmark.
// Usage: swift scripts/make-icon.swift <output-iconset-dir>
// Then:  iconutil -c icns <output-iconset-dir> -o scripts/MacGuardPro.icns
import AppKit
import Foundation

let args = CommandLine.arguments
let outDir = args.count > 1 ? args[1] : "/tmp/AppIcon.iconset"

func renderIcon(size: CGFloat) -> NSImage {
    let s = size / 1024.0  // design canvas is 1024x1024, origin bottom-left
    let image = NSImage(size: NSSize(width: size, height: size))
    image.lockFocus()
    guard let ctx = NSGraphicsContext.current?.cgContext else { return image }
    
    // Squircle clip (macOS icon grid radius = 22.37% of size)
    let squircle = NSBezierPath(roundedRect: NSRect(x: 0, y: 0, width: size, height: size),
                                xRadius: 229 * s, yRadius: 229 * s)
    squircle.addClip()
    
    // Background: diagonal gradient, deep indigo -> royal blue -> cyan
    let bgColors = [
        NSColor(srgbRed: 27.0/255, green: 42.0/255, blue: 120.0/255, alpha: 1).cgColor,
        NSColor(srgbRed: 37.0/255, green: 99.0/255, blue: 235.0/255, alpha: 1).cgColor,
        NSColor(srgbRed: 6.0/255, green: 182.0/255, blue: 212.0/255, alpha: 1).cgColor,
    ] as CFArray
    if let grad = CGGradient(colorsSpace: NSColorSpace.deviceRGB.cgColorSpace,
                             colors: bgColors, locations: [0, 0.45, 1]) {
        ctx.drawLinearGradient(grad,
                               start: CGPoint(x: 0, y: size),
                               end: CGPoint(x: size, y: 0),
                               options: [])
    }
    
    // Gloss: white fade from the top edge
    let glossColors = [
        NSColor.white.withAlphaComponent(0.20).cgColor,
        NSColor.white.withAlphaComponent(0).cgColor,
    ] as CFArray
    if let gloss = CGGradient(colorsSpace: NSColorSpace.deviceRGB.cgColorSpace,
                              colors: glossColors, locations: [0, 1]) {
        ctx.drawLinearGradient(gloss,
                               start: CGPoint(x: 0, y: size),
                               end: CGPoint(x: 0, y: size * 0.45),
                               options: [])
    }
    
    func P(_ x: CGFloat, _ y: CGFloat) -> NSPoint { NSPoint(x: x * s, y: y * s) }
    
    // Shield (heater shape, centered upper-middle)
    let shield = NSBezierPath()
    shield.move(to: P(298, 792))
    shield.curve(to: P(726, 792), controlPoint1: P(420, 764), controlPoint2: P(604, 764))
    shield.curve(to: P(745, 650), controlPoint1: P(730, 732), controlPoint2: P(745, 690))
    shield.curve(to: P(512, 352), controlPoint1: P(738, 515), controlPoint2: P(648, 408))
    shield.curve(to: P(279, 650), controlPoint1: P(376, 408), controlPoint2: P(286, 515))
    shield.curve(to: P(298, 792), controlPoint1: P(279, 690), controlPoint2: P(294, 732))
    shield.close()
    
    NSColor.white.setFill()
    ctx.saveGState()
    ctx.setShadow(offset: CGSize(width: 0, height: -10 * s), blur: 22 * s,
                  color: NSColor.black.withAlphaComponent(0.30).cgColor)
    shield.fill()
    ctx.restoreGState()
    
    // Check mark inside the shield
    let check = NSBezierPath()
    check.move(to: P(405, 600))
    check.line(to: P(482, 512))
    check.line(to: P(632, 685))
    check.lineWidth = 62 * s
    check.lineCapStyle = .round
    check.lineJoinStyle = .round
    NSColor(srgbRed: 29.0/255, green: 78.0/255, blue: 216.0/255, alpha: 1).setStroke()
    check.stroke()
    
    // Wordmark
    let word = "MGP"
    let attrs: [NSAttributedString.Key: Any] = [
        .font: NSFont.systemFont(ofSize: 185 * s, weight: .heavy),
        .kern: 6 * s,
        .foregroundColor: NSColor.white.withAlphaComponent(0.97),
    ]
    let wordStr = NSAttributedString(string: word, attributes: attrs)
    let wordSize = wordStr.size()
    wordStr.draw(at: NSPoint(x: (size - wordSize.width) / 2, y: 150 * s))
    
    image.unlockFocus()
    return image
}

func writePNG(_ image: NSImage, to path: String) throws {
    guard let tiff = image.tiffRepresentation,
          let rep = NSBitmapImageRep(data: tiff),
          let png = rep.representation(using: .png, properties: [:]) else {
        throw NSError(domain: "make-icon", code: 1, userInfo: [NSLocalizedDescriptionKey: "PNG conversion failed for \(path)"])
    }
    try png.write(to: URL(filePath: path))
}

let fm = FileManager.default
try fm.createDirectory(atPath: outDir, withIntermediateDirectories: true)
let sizes: [(name: String, px: CGFloat)] = [
    ("icon_16x16.png", 16),
    ("icon_16x16@2x.png", 32),
    ("icon_32x32.png", 32),
    ("icon_32x32@2x.png", 64),
    ("icon_128x128.png", 128),
    ("icon_128x128@2x.png", 256),
    ("icon_256x256.png", 256),
    ("icon_256x256@2x.png", 512),
    ("icon_512x512.png", 512),
    ("icon_512x512@2x.png", 1024),
]
for entry in sizes {
    let img = renderIcon(size: entry.px)
    try writePNG(img, to: outDir + "/" + entry.name)
    print("wrote \(entry.name) (\(Int(entry.px))px)")
}
// Preview at 1024 for quick visual check
try writePNG(renderIcon(size: 1024), to: "/tmp/mgtest/icon-1024.png")
print("preview: /tmp/mgtest/icon-1024.png")
