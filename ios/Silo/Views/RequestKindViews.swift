import SiloCore
import SwiftUI

extension RequestKind {
    /// Orange stays reserved for warnings.
    var color: Color {
        switch self {
        case .gitServer: .blue
        case .gitSigning: .green
        case .login: .purple
        case .command: .teal
        case .serverApproval: .brown
        case .fileSignature: .gray
        case .unknown: .red
        }
    }

    var label: LocalizedStringResource {
        switch self {
        case .gitServer: "Git server"
        case .gitSigning: "Git signing"
        case .login: "SSH login"
        case .command: "Command"
        case .serverApproval: "Server command"
        case .fileSignature: "File signature"
        case .unknown: "Unknown data"
        }
    }
}

/// The kind in words, in its colour.
struct RequestKindBadge: View {
    let kind: RequestKind
    var font: Font = .caption
    var body: some View {
        Text(kind.label)
            .font(font.weight(.semibold))
            .lineLimit(1)
            .padding(.horizontal, 8).padding(.vertical, 3)
            .background(kind.color.opacity(0.18), in: .capsule)
            .foregroundStyle(kind.color)
    }
}

/// A request's title with its kind. When both say the same ("Git signing"), the
/// coloured capsule is the title.
struct RequestHeading: View {
    let title: String
    let kind: RequestKind?
    var font: Font = .headline
    /// The capsule's font when it stands in for the title.
    var badgeFont: Font = .subheadline

    var body: some View {
        if let kind {
            if String(localized: kind.label) == title {
                RequestKindBadge(kind: kind, font: badgeFont)
            } else {
                ViewThatFits(in: .horizontal) {
                    HStack(spacing: 8) { text.lineLimit(1); RequestKindBadge(kind: kind) }
                    VStack(alignment: .leading, spacing: 4) { text; RequestKindBadge(kind: kind) }
                }
            }
        } else {
            text
        }
    }

    private var text: some View { Text(title).font(font) }
}
