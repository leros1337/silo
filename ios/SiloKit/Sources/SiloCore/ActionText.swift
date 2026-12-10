import Foundation
import SiloProtocol

/// How an action's command is written for the user (§4.1.1): the same
/// command line the desktop sends to the server, with characters that could
/// hide part of it (controls, line breaks, bidi and zero-width marks) escaped.
public enum ActionText {
    static let plain = Set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_@%+=:,./-".unicodeScalars)

    /// POSIX shell quoting, identical to the desktop's (proto/vectors/action.json).
    public static func shellQuote(_ s: String) -> String {
        if !s.isEmpty, s.unicodeScalars.allSatisfy(plain.contains) { return s }
        return "'" + s.replacingOccurrences(of: "'", with: #"'\''"#) + "'"
    }

    public static func shellJoin(_ argv: [String]) -> String { argv.map(shellQuote).joined(separator: " ") }

    /// Escapes every scalar that is not plainly visible text.
    public static func visible(_ s: String) -> String {
        var out = ""
        for u in s.unicodeScalars {
            switch u.properties.generalCategory {
            case .control, .format, .lineSeparator, .paragraphSeparator, .surrogate, .privateUse, .unassigned:
                switch u {
                case "\n": out += "\\n"
                case "\r": out += "\\r"
                case "\t": out += "\\t"
                default: out += "\\u{" + String(u.value, radix: 16, uppercase: true) + "}"
                }
            default:
                out.unicodeScalars.append(u)
            }
        }
        return out
    }

    /// The command line as shown on the phone.
    public static func command(_ argv: [String]) -> String { visible(shellJoin(argv)) }

    static func validName(_ s: String) -> Bool {
        guard (1 ... 64).contains(s.count), let first = s.unicodeScalars.first else { return false }
        let ok = Set("abcdefghijklmnopqrstuvwxyz0123456789._-".unicodeScalars)
        return s.unicodeScalars.allSatisfy(ok.contains) && first != "." && first != "_" && first != "-"
    }

    /// Shape checks of §4.1.1 (the cross-check against the login is separate).
    static func wellFormed(_ a: SignRequest.Action) -> Bool {
        guard validName(a.name), !a.host.isEmpty, !a.user.isEmpty, a.hostKey.hasPrefix("SHA256:"),
              let first = a.argv.first, !first.isEmpty, a.argv.count <= 64 else { return false }
        switch a.via {
        case "ssh": return a.dir == nil
        case "git": return a.dir?.isEmpty == false
        default: return false
        }
    }
}
