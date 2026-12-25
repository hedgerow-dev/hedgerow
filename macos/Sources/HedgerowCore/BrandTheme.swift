import AppKit
import SwiftUI

public enum BrandTheme {
    private static func adaptive(light: NSColor, dark: NSColor) -> Color {
        Color(nsColor: NSColor(name: nil) { appearance in
            let match = appearance.bestMatch(from: [.darkAqua, .vibrantDark, .aqua, .vibrantLight])
            switch match {
            case .darkAqua, .vibrantDark:
                return dark
            default:
                return light
            }
        })
    }

    private static func hex(_ value: UInt32, alpha: CGFloat = 1.0) -> NSColor {
        let r = CGFloat((value >> 16) & 0xFF) / 255.0
        let g = CGFloat((value >> 8) & 0xFF) / 255.0
        let b = CGFloat(value & 0xFF) / 255.0
        return NSColor(srgbRed: r, green: g, blue: b, alpha: alpha)
    }

    public static let background = adaptive(light: hex(0xFCF3E3), dark: hex(0x0A1922))
    public static let subtleSurface = adaptive(light: hex(0xF7ECDD), dark: hex(0x102430))
    public static let card = adaptive(light: hex(0xFFF8EE), dark: hex(0x152E3C))
    public static let border = adaptive(
        light: hex(0x013D5A, alpha: 0.14),
        dark: hex(0xFCF3E3, alpha: 0.12)
    )
    public static let primaryInk = adaptive(light: hex(0x013D5A), dark: hex(0xFCF3E3))
    public static let mutedInk = adaptive(light: hex(0x4E6470), dark: hex(0x9CB1BC))
    public static let protected = adaptive(light: hex(0x2E6830), dark: hex(0x68B26B))
    public static let sageText = adaptive(light: hex(0x4A6B45), dark: hex(0x94B68D))
    public static let herb = adaptive(light: hex(0x708C69), dark: hex(0x708C69))
    public static let highlight = adaptive(light: hex(0xB0D3CE), dark: hex(0x224A52))
    public static let warningText = adaptive(light: hex(0x9A5A1E), dark: hex(0xF4A25B))
    public static let warningDot = adaptive(light: hex(0xF4A25B), dark: hex(0xF4A25B))
    public static let blocked = adaptive(light: hex(0xB83228), dark: hex(0xE86A60))

    public static let marigoldNS = hex(0xF4A25B)
    public static let crimsonNS = hex(0xB83228)
    public static let crimsonDarkNS = hex(0xE86A60)
}

public enum MenuBarVisualState: Equatable, Sendable {
    case protected
    case paused(minutesLeft: Int)
    case stopped
    case attention
    case unreadBlock(count: Int)

    public var accessibilityDescription: String {
        switch self {
        case .protected:
            return "Hedgerow: Protected"
        case .paused(let minutesLeft):
            let unit = minutesLeft == 1 ? "minute" : "minutes"
            return "Hedgerow: Paused for \(minutesLeft) \(unit)"
        case .stopped:
            return "Hedgerow: Stopped"
        case .attention:
            return "Hedgerow: Attention needed"
        case .unreadBlock(let count):
            let noun = count == 1 ? "package" : "packages"
            return "Hedgerow: Blocked \(count) \(noun)"
        }
    }
}

@MainActor
public enum MenuBarGateIcon {
    public static func image(for state: MenuBarVisualState) -> NSImage {
        let size = NSSize(width: 18, height: 18)
        let usesBadge: Bool
        switch state {
        case .attention, .unreadBlock:
            usesBadge = true
        case .protected, .paused, .stopped:
            usesBadge = false
        }

        let image = NSImage(size: size, flipped: false) { rect in
            guard let ctx = NSGraphicsContext.current?.cgContext else { return false }
            ctx.saveGState()
            defer { ctx.restoreGState() }

            let isDark: Bool
            if let match = NSApp.effectiveAppearance.bestMatch(from: [.darkAqua, .vibrantDark, .aqua, .vibrantLight]) {
                isDark = (match == .darkAqua || match == .vibrantDark)
            } else {
                isDark = false
            }

            let ink: NSColor = usesBadge ? (isDark ? .white : .black) : .black
            ink.setFill()
            ink.setStroke()

            // Gate glyph inspired by Hedgerow's redacted-bar "hr" logo mark.
            switch state {
            case .protected, .attention, .unreadBlock:
                drawSolidGate(in: ctx, color: ink)
            case .paused:
                drawPausedGate(in: ctx, color: ink)
            case .stopped:
                drawStoppedGate(in: ctx, color: ink)
            }

            switch state {
            case .attention:
                drawBadgeDot(in: ctx, center: CGPoint(x: 14.5, y: 14.0), radius: 2.8, color: BrandTheme.marigoldNS)
            case .unreadBlock:
                let dotColor = isDark ? BrandTheme.crimsonDarkNS : BrandTheme.crimsonNS
                drawBadgeDot(in: ctx, center: CGPoint(x: 14.5, y: 14.0), radius: 2.9, color: dotColor)
            default:
                break
            }

            return true
        }
        image.isTemplate = !usesBadge
        image.accessibilityDescription = state.accessibilityDescription
        return image
    }

    public static func markView(size: CGFloat = 20) -> some View {
        ZStack(alignment: .bottomLeading) {
            RoundedRectangle(cornerRadius: size * 0.24, style: .continuous)
                .fill(BrandTheme.primaryInk)
                .frame(width: size, height: size)

            VStack(alignment: .leading, spacing: size * 0.14) {
                HStack(spacing: size * 0.12) {
                    RoundedRectangle(cornerRadius: 1.2)
                        .fill(BrandTheme.background)
                        .frame(width: size * 0.16, height: size * 0.56)
                    VStack(alignment: .leading, spacing: size * 0.14) {
                        RoundedRectangle(cornerRadius: 1.2)
                            .fill(BrandTheme.background)
                            .frame(width: size * 0.42, height: size * 0.16)
                        RoundedRectangle(cornerRadius: 1.2)
                            .fill(BrandTheme.herb)
                            .frame(width: size * 0.28, height: size * 0.16)
                    }
                }
            }
            .padding(size * 0.18)
        }
        .accessibilityHidden(true)
    }

    private static func drawSolidGate(in ctx: CGContext, color: NSColor) {
        ctx.setFillColor(color.cgColor)
        // Left vertical post (h spine).
        let leftPost = CGPath(roundedRect: CGRect(x: 3.0, y: 3.0, width: 2.6, height: 12.0), cornerWidth: 1.0, cornerHeight: 1.0, transform: nil)
        ctx.addPath(leftPost)
        // Upper redacted gate bar.
        let topBar = CGPath(roundedRect: CGRect(x: 6.4, y: 9.2, width: 8.6, height: 2.5), cornerWidth: 1.0, cornerHeight: 1.0, transform: nil)
        ctx.addPath(topBar)
        // Lower gate bar + arch leg (r stem).
        let lowerBar = CGPath(roundedRect: CGRect(x: 6.4, y: 5.0, width: 6.0, height: 2.4), cornerWidth: 1.0, cornerHeight: 1.0, transform: nil)
        ctx.addPath(lowerBar)
        let rightFoot = CGPath(roundedRect: CGRect(x: 10.0, y: 3.0, width: 2.4, height: 3.6), cornerWidth: 0.9, cornerHeight: 0.9, transform: nil)
        ctx.addPath(rightFoot)
        ctx.fillPath()
    }

    private static func drawPausedGate(in ctx: CGContext, color: NSColor) {
        ctx.setFillColor(color.withAlphaComponent(0.95).cgColor)
        let leftPost = CGPath(roundedRect: CGRect(x: 3.0, y: 3.0, width: 2.4, height: 12.0), cornerWidth: 1.0, cornerHeight: 1.0, transform: nil)
        ctx.addPath(leftPost)
        ctx.fillPath()

        // Lifted gate arm (angled open).
        ctx.saveGState()
        ctx.translateBy(x: 6.2, y: 9.0)
        ctx.rotate(by: 0.42)
        let arm = CGPath(roundedRect: CGRect(x: 0, y: -1.1, width: 8.8, height: 2.2), cornerWidth: 0.9, cornerHeight: 0.9, transform: nil)
        ctx.addPath(arm)
        ctx.setFillColor(color.withAlphaComponent(0.65).cgColor)
        ctx.fillPath()
        ctx.restoreGState()

        // Small lower stub.
        ctx.setFillColor(color.withAlphaComponent(0.45).cgColor)
        let stub = CGPath(roundedRect: CGRect(x: 6.6, y: 4.5, width: 4.8, height: 2.0), cornerWidth: 0.8, cornerHeight: 0.8, transform: nil)
        ctx.addPath(stub)
        ctx.fillPath()
    }

    private static func drawStoppedGate(in ctx: CGContext, color: NSColor) {
        ctx.setStrokeColor(color.withAlphaComponent(0.85).cgColor)
        ctx.setLineWidth(1.4)

        let leftPost = CGPath(roundedRect: CGRect(x: 3.2, y: 3.5, width: 2.4, height: 11.0), cornerWidth: 0.9, cornerHeight: 0.9, transform: nil)
        ctx.addPath(leftPost)
        let bar = CGPath(roundedRect: CGRect(x: 6.8, y: 8.8, width: 7.4, height: 2.4), cornerWidth: 0.9, cornerHeight: 0.9, transform: nil)
        ctx.addPath(bar)
        ctx.strokePath()

        // Diagonal slash.
        ctx.setLineCap(.round)
        ctx.setLineWidth(1.55)
        ctx.move(to: CGPoint(x: 2.8, y: 2.8))
        ctx.addLine(to: CGPoint(x: 15.2, y: 15.2))
        ctx.strokePath()
    }

    private static func drawBadgeDot(in ctx: CGContext, center: CGPoint, radius: CGFloat, color: NSColor) {
        // Subtle cutout ring so the dot stays sharp over the gate corner.
        ctx.saveGState()
        ctx.setBlendMode(.clear)
        let ringRect = CGRect(x: center.x - radius - 1.1, y: center.y - radius - 1.1, width: (radius + 1.1) * 2, height: (radius + 1.1) * 2)
        ctx.fillEllipse(in: ringRect)
        ctx.restoreGState()

        ctx.setFillColor(color.cgColor)
        let dotRect = CGRect(x: center.x - radius, y: center.y - radius, width: radius * 2, height: radius * 2)
        ctx.fillEllipse(in: dotRect)
    }
}
