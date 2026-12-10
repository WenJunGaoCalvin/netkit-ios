import UIKit
import SwiftTerm

struct TerminalTheme: Identifiable, Hashable {
    let name: String
    let background: UInt32
    let foreground: UInt32
    let cursor: UInt32
    let ansi: [UInt32] // 16 colours

    var id: String { name }

    static let defaultName = "Midnight"

    static let all: [TerminalTheme] = [
        TerminalTheme(name: "Midnight", background: 0x0F1419, foreground: 0xE6E1CF, cursor: 0x2DD4BF,
                      ansi: [0x1E232B, 0xF07178, 0xAAD94C, 0xFFB454, 0x59C2FF, 0xD2A6FF, 0x95E6CB, 0xC7C7C7,
                             0x5C6773, 0xFF8F96, 0xC2E67F, 0xFFC97A, 0x80D4FF, 0xE0C4FF, 0xB8F0DE, 0xFFFFFF]),
        TerminalTheme(name: "Dracula", background: 0x282A36, foreground: 0xF8F8F2, cursor: 0xF8F8F2,
                      ansi: [0x21222C, 0xFF5555, 0x50FA7B, 0xF1FA8C, 0xBD93F9, 0xFF79C6, 0x8BE9FD, 0xF8F8F2,
                             0x6272A4, 0xFF6E6E, 0x69FF94, 0xFFFFA5, 0xD6ACFF, 0xFF92DF, 0xA4FFFF, 0xFFFFFF]),
        TerminalTheme(name: "Solarized Dark", background: 0x002B36, foreground: 0x839496, cursor: 0x93A1A1,
                      ansi: [0x073642, 0xDC322F, 0x859900, 0xB58900, 0x268BD2, 0xD33682, 0x2AA198, 0xEEE8D5,
                             0x002B36, 0xCB4B16, 0x586E75, 0x657B83, 0x839496, 0x6C71C4, 0x93A1A1, 0xFDF6E3]),
        TerminalTheme(name: "Green Phosphor", background: 0x000000, foreground: 0x33FF66, cursor: 0x33FF66,
                      ansi: [0x000000, 0x1F8F3A, 0x33FF66, 0x9CFF57, 0x2BB673, 0x66FF99, 0x00FFAA, 0xB8FFCC,
                             0x0F3D1C, 0x2FCC55, 0x66FF8C, 0xC8FF8A, 0x55E0A0, 0x99FFBB, 0x66FFD0, 0xE6FFEE]),
        TerminalTheme(name: "Paper", background: 0xFAFAF7, foreground: 0x2E3440, cursor: 0x0F766E,
                      ansi: [0x2E3440, 0xBF2E3B, 0x3B7D3A, 0x9A6B00, 0x2457A6, 0x8A3FA0, 0x137D82, 0xD8DEE9,
                             0x4C566A, 0xD43A47, 0x4E9A4B, 0xB88400, 0x3470C9, 0xA45CBA, 0x1F9AA0, 0xECEFF4]),
    ]

    static func named(_ n: String) -> TerminalTheme { all.first { $0.name == n } ?? all[0] }

    func apply(to view: TerminalView) {
        view.nativeBackgroundColor = Self.ui(background)
        view.nativeForegroundColor = Self.ui(foreground)
        view.caretColor = Self.ui(cursor)
        view.backgroundColor = Self.ui(background)
        view.keyboardAppearance = .dark
        view.installColors(ansi.map(Self.term))
    }

    static func ui(_ hex: UInt32) -> UIColor {
        UIColor(red: CGFloat(hex >> 16 & 0xFF) / 255, green: CGFloat(hex >> 8 & 0xFF) / 255,
                blue: CGFloat(hex & 0xFF) / 255, alpha: 1)
    }

    static func term(_ hex: UInt32) -> SwiftTerm.Color {
        // SwiftTerm colours are 16-bit per channel.
        SwiftTerm.Color(red: UInt16(hex >> 16 & 0xFF) * 257,
                        green: UInt16(hex >> 8 & 0xFF) * 257,
                        blue: UInt16(hex & 0xFF) * 257)
    }
}
