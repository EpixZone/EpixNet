// Compare the icons Launch Services supplies for two staged app bundles.
import AppKit

func pixels(for path: String, size: Int) -> Data {
    let icon = NSWorkspace.shared.icon(forFile: path)
    let bitmap = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: size, pixelsHigh: size,
        bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
        colorSpaceName: .deviceRGB, bytesPerRow: size * 4, bitsPerPixel: 32)!
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: bitmap)
    icon.draw(in: NSRect(x: 0, y: 0, width: size, height: size), from: .zero,
              operation: .copy, fraction: 1)
    NSGraphicsContext.restoreGraphicsState()
    return Data(bytes: bitmap.bitmapData!, count: bitmap.bytesPerRow * size)
}

for size in [32, 128, 512] {
    let expected = pixels(for: CommandLine.arguments[1], size: size)
    let actual = pixels(for: CommandLine.arguments[2], size: size)
    guard expected == actual, Set(expected).count > 1 else {
        fputs("Browser and reference icons differ or are blank at \(size) px\n", stderr)
        exit(1)
    }
    print("Launch Services icons match at \(size) px")
}
