// Draws assets/AppIcon.icns: a culvert, rings receding to daylight, with a stream running out of it.
//   swift scripts/icon.swift <output.iconset folder>
import AppKit

func color(_ hex: Int, _ a: CGFloat = 1) -> CGColor {
    CGColor(srgbRed: CGFloat(hex >> 16 & 255) / 255, green: CGFloat(hex >> 8 & 255) / 255, blue: CGFloat(hex & 255) / 255, alpha: a)
}

func gradient(_ c: CGContext, _ top: CGColor, _ bottom: CGColor, _ y1: CGFloat, _ y0: CGFloat) {
    let g = CGGradient(colorsSpace: CGColorSpace(name: CGColorSpace.sRGB), colors: [top, bottom] as CFArray, locations: [0, 1])!
    c.drawLinearGradient(g, start: CGPoint(x: 0, y: y1), end: CGPoint(x: 0, y: y0), options: [.drawsBeforeStartLocation, .drawsAfterEndLocation])
}

/// Tunnel mouth: half circle on straight walls, standing on `floor`.
func arch(_ r: CGFloat, _ spring: CGFloat, _ floor: CGFloat) -> CGPath {
    let p = CGMutablePath()
    p.move(to: CGPoint(x: 512 - r, y: floor))
    p.addLine(to: CGPoint(x: 512 - r, y: spring))
    p.addArc(center: CGPoint(x: 512, y: spring), radius: r, startAngle: .pi, endAngle: 0, clockwise: true)
    p.addLine(to: CGPoint(x: 512 + r, y: floor))
    p.closeSubpath()
    return p
}

func draw(_ c: CGContext) {
    // macOS icon grid: 824 pt tile in a 1024 pt canvas
    let tile = CGPath(roundedRect: CGRect(x: 100, y: 100, width: 824, height: 824), cornerWidth: 186, cornerHeight: 186, transform: nil)
    c.saveGState()
    c.setShadow(offset: CGSize(width: 0, height: -10), blur: 24, color: color(0x000000, 0.3))
    c.addPath(tile); c.setFillColor(color(0x12324A)); c.fillPath()
    c.restoreGState()
    c.addPath(tile); c.clip()
    gradient(c, color(0x2A6F8E), color(0x0E2A40), 924, 100)
    // rings, each darker and smaller, then daylight
    let rings: [(CGFloat, CGFloat, CGFloat, Int, Int)] = [
        (318, 500, 100, 0xE9F1F2, 0xB9CDD3), (254, 488, 100, 0x1B4A63, 0x123549),
        (190, 474, 100, 0x123A50, 0x0C2A3C), (126, 458, 100, 0xFFE9A8, 0xFFB74A)]
    for (r, spring, floor, top, bottom) in rings {
        c.saveGState()
        c.addPath(arch(r, spring, floor)); c.clip()
        gradient(c, color(top), color(bottom), spring + r, floor + 150)
        c.restoreGState()
    }
    // the stream widens towards the viewer
    let s = CGMutablePath()
    s.move(to: CGPoint(x: 386, y: 392)); s.addLine(to: CGPoint(x: 638, y: 392))
    s.addCurve(to: CGPoint(x: 850, y: 90), control1: CGPoint(x: 660, y: 280), control2: CGPoint(x: 750, y: 180))
    s.addLine(to: CGPoint(x: 174, y: 90))
    s.addCurve(to: CGPoint(x: 386, y: 392), control1: CGPoint(x: 274, y: 180), control2: CGPoint(x: 364, y: 280))
    c.saveGState(); c.addPath(s); c.clip()
    gradient(c, color(0x8FE3E8), color(0x1E93B8), 392, 100)
    c.restoreGState()
    c.setLineCap(.round); c.setStrokeColor(color(0xFFFFFF, 0.55)); c.setLineWidth(16)
    for (x0, x1, y) in [(452, 572, 330), (356, 486, 252), (560, 700, 214)] as [(CGFloat, CGFloat, CGFloat)] {
        c.move(to: CGPoint(x: x0, y: y)); c.addLine(to: CGPoint(x: x1, y: y)); c.strokePath()
    }
}

let out = CommandLine.arguments[1]
try FileManager.default.createDirectory(atPath: out, withIntermediateDirectories: true)
for (pt, scale) in [(16, 1), (16, 2), (32, 1), (32, 2), (128, 1), (128, 2), (256, 1), (256, 2), (512, 1), (512, 2)] {
    let n = pt * scale
    let c = CGContext(data: nil, width: n, height: n, bitsPerComponent: 8, bytesPerRow: 0,
                      space: CGColorSpace(name: CGColorSpace.sRGB)!, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
    c.scaleBy(x: CGFloat(n) / 1024, y: CGFloat(n) / 1024)
    draw(c)
    let png = NSBitmapImageRep(cgImage: c.makeImage()!).representation(using: .png, properties: [:])!
    try png.write(to: URL(fileURLWithPath: "\(out)/icon_\(pt)x\(pt)\(scale == 2 ? "@2x" : "").png"))
}
