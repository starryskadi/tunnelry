// Draws the GitHub banner (1280 x 640, at double size): icon, name, one line, and the app itself.
//   swift scripts/banner.swift <icon.png> <screenshot.png> <out.png>
import AppKit

func gray(_ hex: Int) -> NSColor {
    NSColor(srgbRed: CGFloat(hex >> 16 & 255) / 255, green: CGFloat(hex >> 8 & 255) / 255, blue: CGFloat(hex & 255) / 255, alpha: 1)
}

let a = CommandLine.arguments
let (icon, shot) = (NSImage(contentsOfFile: a[1])!, NSImage(contentsOfFile: a[2])!)
let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: 2560, pixelsHigh: 1280, bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true,
                           isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
let g = NSGraphicsContext(bitmapImageRep: rep)!
NSGraphicsContext.current = g
g.imageInterpolation = .high
g.cgContext.scaleBy(x: 2, y: 2)
gray(0xF7F6F3).setFill()
NSRect(x: 0, y: 0, width: 1280, height: 640).fill()

func text(_ s: String, _ size: CGFloat, _ weight: NSFont.Weight, _ color: Int, _ x: CGFloat, _ y: CGFloat) {
    NSAttributedString(string: s, attributes: [.font: NSFont.systemFont(ofSize: size, weight: weight), .foregroundColor: gray(color)])
        .draw(at: NSPoint(x: x, y: y))
}
icon.draw(in: NSRect(x: 62, y: 400, width: 132, height: 132))
text("Tunnelry", 76, .bold, 0x37352F, 74, 296)
text("Several WireGuard VPNs at once.", 27, .medium, 0x37352F, 78, 244)
text("You choose what uses each one.", 27, .medium, 0x37352F, 78, 208)
text("For macOS. Free and open source.", 20, .regular, 0x787774, 78, 150)

// the window runs off the lower right edge
let w: CGFloat = 780, h = w * shot.size.height / shot.size.width
let frame = NSRect(x: 590, y: 560 - h, width: w, height: h)
let path = NSBezierPath(roundedRect: frame, xRadius: 14, yRadius: 14)
NSGraphicsContext.saveGraphicsState()
let shadow = NSShadow()
shadow.shadowColor = NSColor.black.withAlphaComponent(0.28)
shadow.shadowBlurRadius = 40
shadow.shadowOffset = NSSize(width: 0, height: -14)
shadow.set()
gray(0x191919).setFill()
path.fill()
NSGraphicsContext.restoreGraphicsState()
NSGraphicsContext.saveGraphicsState()
path.addClip()
shot.draw(in: frame)
NSGraphicsContext.restoreGraphicsState()
try rep.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: a[3]))
