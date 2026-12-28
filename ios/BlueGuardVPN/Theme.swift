import SwiftUI

/// Strict blue-and-white palette shared with BlueGuardVPN Android & Desktop.
/// Zero red, green, black, or grey colors anywhere in the UI.
enum BlueGuardTheme {
    /// Pure white card and primary surface (`#FFFFFF`).
    static let background = Color(hex: 0xFFFFFF)
    /// Soft ice-blue page canvas (`#F4F8FC`).
    static let surface = Color(hex: 0xF4F8FC)
    /// Primary brand royal blue (`#0F52BA`).
    static let primary = Color(hex: 0x0F52BA)
    /// Active/pressed cobalt blue (`#1D4ED8`).
    static let primaryDark = Color(hex: 0x1D4ED8)
    /// Secondary bright blue (`#3B82F6`).
    static let secondary = Color(hex: 0x3B82F6)
    /// Soft blue container & pill fill (`#DBEAFE`).
    static let softContainer = Color(hex: 0xDBEAFE)
    /// Deep navy primary ink (`#0F172A`).
    static let textPrimary = Color(hex: 0x0F172A)
    /// Strong blue secondary ink (`#1E3A8A`).
    static let textAccent = Color(hex: 0x1E3A8A)
    /// Strong blue outline / error emphasis (`#1E40AF`).
    static let borderStrong = Color(hex: 0x1E40AF)
    /// Soft blue card outline derived from `#DBEAFE` / `#3B82F6`.
    static let borderSoft = Color(hex: 0xDBEAFE)
    /// Pure white text/icon ink for primary blue buttons (`#FFFFFF`).
    static let onPrimary = Color(hex: 0xFFFFFF)
    /// Translucent blue shadow tint.
    static let shadow = Color(hex: 0x0F52BA).opacity(0.14)
    /// Deep blue shadow tint for the hero connect button.
    static let heroShadow = Color(hex: 0x0F52BA).opacity(0.28)
}

private extension Color {
    init(hex: UInt32, opacity: Double = 1.0) {
        let red = Double((hex >> 16) & 0xFF) / 255.0
        let green = Double((hex >> 8) & 0xFF) / 255.0
        let blue = Double(hex & 0xFF) / 255.0
        self.init(.sRGB, red: red, green: green, blue: blue, opacity: opacity)
    }
}

struct BlueGuardCardStyle: ViewModifier {
    var highlighted: Bool = false

    func body(content: Content) -> some View {
        content
            .background(BlueGuardTheme.background)
            .clipShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 16, style: .continuous)
                    .stroke(
                        highlighted ? BlueGuardTheme.borderStrong : BlueGuardTheme.borderSoft,
                        lineWidth: highlighted ? 1.5 : 1
                    )
            )
            .shadow(color: BlueGuardTheme.shadow, radius: 10, x: 0, y: 4)
    }
}

extension View {
    func blueGuardCard(highlighted: Bool = false) -> some View {
        modifier(BlueGuardCardStyle(highlighted: highlighted))
    }
}
