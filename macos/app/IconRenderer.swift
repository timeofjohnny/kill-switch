import AppKit

enum AppIconVisualState {
    case on
    case off
    case setup
}

func drawKillSwitchIcon(in ctx: CGContext, size s: CGFloat, state: AppIconVisualState) {
    ctx.saveGState()
    ctx.setAllowsAntialiasing(true)
    ctx.setShouldAntialias(true)
    ctx.interpolationQuality = .high

    let cs = CGColorSpaceCreateDeviceRGB()
    let isOff = (state == .off)

    let margin = s * 0.085
    let rect = CGRect(x: margin, y: margin, width: s - margin * 2, height: s - margin * 2)
    let cornerR = rect.width * 0.235
    let outerPath = CGPath(roundedRect: rect, cornerWidth: cornerR, cornerHeight: cornerR, transform: nil)

    let c1: CGColor // bottom-left accent
    let c2: CGColor // top-right accent
    let bgDark: CGColor
    let bgMid: CGColor
    let symTop: CGColor
    let symBot: CGColor

    switch state {
    case .off:
        c1 = CGColor(srgbRed: 0.48, green: 0.54, blue: 0.62, alpha: 1.0)
        c2 = CGColor(srgbRed: 0.72, green: 0.76, blue: 0.82, alpha: 1.0)
        bgDark = CGColor(srgbRed: 0.09, green: 0.11, blue: 0.13, alpha: 1.0)
        bgMid = CGColor(srgbRed: 0.15, green: 0.17, blue: 0.20, alpha: 1.0)
        symTop = CGColor(srgbRed: 0.68, green: 0.73, blue: 0.79, alpha: 0.92)
        symBot = CGColor(srgbRed: 0.45, green: 0.50, blue: 0.57, alpha: 0.92)
    case .setup:
        c1 = CGColor(srgbRed: 0.18, green: 0.82, blue: 0.98, alpha: 1.0)
        c2 = CGColor(srgbRed: 1.00, green: 0.74, blue: 0.22, alpha: 1.0)
        bgDark = CGColor(srgbRed: 0.08, green: 0.11, blue: 0.12, alpha: 1.0)
        bgMid = CGColor(srgbRed: 0.14, green: 0.17, blue: 0.17, alpha: 1.0)
        symTop = CGColor(srgbRed: 1.00, green: 0.78, blue: 0.26, alpha: 1.0)
        symBot = CGColor(srgbRed: 0.20, green: 0.84, blue: 0.98, alpha: 1.0)
    case .on:
        c1 = CGColor(srgbRed: 0.15, green: 0.84, blue: 0.98, alpha: 1.0)
        c2 = CGColor(srgbRed: 0.24, green: 0.95, blue: 0.58, alpha: 1.0)
        bgDark = CGColor(srgbRed: 0.07, green: 0.11, blue: 0.12, alpha: 1.0)
        bgMid = CGColor(srgbRed: 0.11, green: 0.16, blue: 0.16, alpha: 1.0)
        symTop = CGColor(srgbRed: 0.30, green: 0.97, blue: 0.62, alpha: 1.0)
        symBot = CGColor(srgbRed: 0.17, green: 0.84, blue: 0.98, alpha: 1.0)
    }

    // 1. Subtle outer drop shadow
    ctx.saveGState()
    ctx.setShadow(offset: CGSize(width: 0, height: -s * 0.018), blur: s * 0.045, color: CGColor(srgbRed: 0, green: 0, blue: 0, alpha: 0.42))
    ctx.addPath(outerPath)
    ctx.setFillColor(bgDark)
    ctx.fillPath()
    ctx.restoreGState()

    // 2. Dark obsidian interior + soft ambient corner glows
    ctx.addPath(outerPath)
    ctx.clip()

    if let bgGrad = CGGradient(colorsSpace: cs, colors: [bgDark, bgMid] as CFArray, locations: [0.0, 1.0]) {
        ctx.drawLinearGradient(
            bgGrad,
            start: CGPoint(x: rect.minX, y: rect.minY),
            end: CGPoint(x: rect.maxX, y: rect.maxY),
            options: []
        )
    }

    let glowAlpha: CGFloat = isOff ? 0.10 : 0.22
    let glowCorners: [(CGPoint, CGColor)] = [
        (CGPoint(x: rect.minX + rect.width * 0.15, y: rect.minY + rect.height * 0.15), c1),
        (CGPoint(x: rect.maxX - rect.width * 0.15, y: rect.maxY - rect.height * 0.15), c2),
    ]
    for (pt, col) in glowCorners {
        if let colA = col.copy(alpha: glowAlpha),
           let colZ = col.copy(alpha: 0.0),
           let g = CGGradient(colorsSpace: cs, colors: [colA, colZ] as CFArray, locations: [0.0, 1.0]) {
            ctx.drawRadialGradient(g, startCenter: pt, startRadius: 0, endCenter: pt, endRadius: rect.width * 0.72, options: [])
        }
    }

    // 3. Gradient-filled Apple SF Symbol shield (lock.shield.fill / exclamationmark.shield.fill / shield.slash.fill)
    let symName: String
    switch state {
    case .on: symName = "lock.shield.fill"
    case .setup: symName = "exclamationmark.shield.fill"
    case .off: symName = "shield.slash.fill"
    }
    let ptSize = s * 0.48
    let cfg = NSImage.SymbolConfiguration(pointSize: ptSize, weight: .semibold)
    if let sym = NSImage(systemSymbolName: symName, accessibilityDescription: nil)?.withSymbolConfiguration(cfg) {
        let sw = sym.size.width
        let sh = sym.size.height
        let symRect = CGRect(
            x: (s - sw) / 2.0,
            y: (s - sh) / 2.0,
            width: sw,
            height: sh
        )

        let pxInt = max(1, Int(s))
        let maskRep = NSBitmapImageRep(
            bitmapDataPlanes: nil,
            pixelsWide: pxInt,
            pixelsHigh: pxInt,
            bitsPerSample: 8,
            samplesPerPixel: 4,
            hasAlpha: true,
            isPlanar: false,
            colorSpaceName: .deviceRGB,
            bytesPerRow: 0,
            bitsPerPixel: 0
        )!
        NSGraphicsContext.saveGraphicsState()
        NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: maskRep)
        sym.draw(in: symRect, from: .zero, operation: .sourceOver, fraction: 1.0)
        NSGraphicsContext.restoreGraphicsState()

        if let symCG = maskRep.cgImage {
            ctx.saveGState()
            if !isOff {
                ctx.setShadow(offset: .zero, blur: s * 0.06, color: c2.copy(alpha: 0.45))
            }
            ctx.clip(to: CGRect(x: 0, y: 0, width: s, height: s), mask: symCG)
            if let symGrad = CGGradient(colorsSpace: cs, colors: [symBot, symTop] as CFArray, locations: [0.0, 1.0]) {
                ctx.drawLinearGradient(
                    symGrad,
                    start: CGPoint(x: symRect.minX, y: symRect.minY),
                    end: CGPoint(x: symRect.maxX, y: symRect.maxY),
                    options: []
                )
            }
            ctx.restoreGState()
        }
    }

    // 4. Liquid Glass luminous diagonal rim
    let rimWidth = s * 0.044
    let insetRect = rect.insetBy(dx: rimWidth * 0.5, dy: rimWidth * 0.5)
    let insetPath = CGPath(roundedRect: insetRect, cornerWidth: cornerR - rimWidth * 0.42, cornerHeight: cornerR - rimWidth * 0.42, transform: nil)
    let rimOutline = insetPath.copy(strokingWithWidth: rimWidth, lineCap: .round, lineJoin: .round, miterLimit: 4)

    ctx.saveGState()
    ctx.addPath(rimOutline)
    ctx.clip()
    let midHighlight = CGColor(srgbRed: 0.90, green: 0.96, blue: 0.97, alpha: isOff ? 0.65 : 0.85)
    if let rimGrad = CGGradient(colorsSpace: cs, colors: [c1, midHighlight, c2] as CFArray, locations: [0.0, 0.48, 1.0]) {
        ctx.drawLinearGradient(
            rimGrad,
            start: CGPoint(x: rect.minX, y: rect.minY),
            end: CGPoint(x: rect.maxX, y: rect.maxY),
            options: []
        )
    }
    ctx.restoreGState()

    // Inner hairline separating rim from obsidian interior
    let innerHairRect = rect.insetBy(dx: rimWidth, dy: rimWidth)
    let innerHairPath = CGPath(roundedRect: innerHairRect, cornerWidth: max(2, cornerR - rimWidth * 0.85), cornerHeight: max(2, cornerR - rimWidth * 0.85), transform: nil)
    ctx.addPath(innerHairPath)
    ctx.setStrokeColor(CGColor(srgbRed: 0, green: 0, blue: 0, alpha: 0.45))
    ctx.setLineWidth(max(1, s * 0.006))
    ctx.strokePath()

    // Crisp outer glass specular highlight edge
    let outerSpecRect = rect.insetBy(dx: s * 0.004, dy: s * 0.004)
    let outerSpecPath = CGPath(roundedRect: outerSpecRect, cornerWidth: cornerR - s * 0.003, cornerHeight: cornerR - s * 0.003, transform: nil)
    ctx.addPath(outerSpecPath)
    ctx.setStrokeColor(CGColor(srgbRed: 1, green: 1, blue: 1, alpha: 0.42))
    ctx.setLineWidth(max(1, s * 0.007))
    ctx.strokePath()

    ctx.restoreGState()
}

func makeAppIconImage(state: AppIconVisualState, pixels: Int = 256) -> NSImage {
    let rep = NSBitmapImageRep(
        bitmapDataPlanes: nil,
        pixelsWide: pixels,
        pixelsHigh: pixels,
        bitsPerSample: 8,
        samplesPerPixel: 4,
        hasAlpha: true,
        isPlanar: false,
        colorSpaceName: .deviceRGB,
        bytesPerRow: 0,
        bitsPerPixel: 0
    )!
    NSGraphicsContext.saveGraphicsState()
    let gctx = NSGraphicsContext(bitmapImageRep: rep)!
    NSGraphicsContext.current = gctx
    drawKillSwitchIcon(in: gctx.cgContext, size: CGFloat(pixels), state: state)
    NSGraphicsContext.restoreGraphicsState()

    let img = NSImage(size: NSSize(width: pixels, height: pixels))
    img.addRepresentation(rep)
    return img
}
