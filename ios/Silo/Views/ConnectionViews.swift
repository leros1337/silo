import SiloCore
import SiloProtocol
import SwiftUI

/// Top-left status on Requests, Keys and Desktops: a cloud, green when every
/// paired desktop that uses relays reaches at least one of them (a dead backup
/// alone doesn't turn it gray, §6.8), gray otherwise. Tapping it checks
/// again and retries pending relay work; it pulses while the check runs. Each desktop's own direct and relay
/// status is on the Desktops tab.
struct ConnectionIndicator: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        let relays = model.connection?.relaysConnected ?? false
        // Nothing to check yet (no desktop uses a relay): an outline, not an error.
        let idle = model.connection.map { !$0.usesRelays } ?? false
        Button {
            Task { await model.retryConnection() }
        } label: {
            Image(systemName: idle ? "cloud" : "cloud.fill")
                .foregroundStyle(relays ? .green : .gray)
                .imageScale(.medium)
                .symbolEffect(.pulse, isActive: model.checkingConnection)
        }
        .disabled(model.checkingConnection)
        .accessibilityLabel(Text(idle ? "No desktop uses a relay yet" : relays ? "Relay connected" : "Relay not connected"))
        .accessibilityHint(Text("Checks the connection and retries the relay"))
        .accessibilityIdentifier("connection-indicator")
    }
}

extension View {
    /// The connection indicator at the top left of a tab's navigation bar.
    func connectionIndicator() -> some View {
        toolbar {
            ToolbarItem(placement: .topBarLeading) { ConnectionIndicator() }
        }
    }
}

/// Direct and relay status plus last seen, for the desktop screen. With backup
/// relays (§6.8), one line per relay.
struct DesktopStatusLines: View {
    let connection: DesktopConnection?
    let activity: DesktopActivity?

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            if let c = connection {
                Label(ConnectionText.direct(c), systemImage: c.isReachableDirectly ? "checkmark.circle.fill" : "xmark.circle")
                    .foregroundStyle(c.isReachableDirectly ? .green : .secondary)
                if c.relays.count > 1 {
                    ForEach(Array(c.relays.enumerated()), id: \.offset) { _, r in
                        Label(ConnectionText.relay(r.presence, host: r.url.host ?? r.url.absoluteString),
                              systemImage: r.presence == .connected ? "checkmark.circle.fill" : "cloud")
                            .foregroundStyle(r.presence == .connected ? .green : .secondary)
                    }
                } else {
                    Label(ConnectionText.relay(c.relay), systemImage: c.relay == .connected ? "checkmark.circle.fill" : "cloud")
                        .foregroundStyle(c.relay == .connected ? .green : .secondary)
                }
            } else {
                Text("Not checked yet.").foregroundStyle(.secondary)
            }
            Text(ConnectionText.lastSeen(activity)).foregroundStyle(.secondary)
        }
        .font(.caption)
    }
}

/// One line for a desktop row: "Direct ✓ 38 ms · Relay ✓", each part green
/// only when that path works.
struct DesktopStatusSummary: View {
    let connection: DesktopConnection?

    var body: some View {
        if let c = connection {
            let parts = ConnectionText.summaryParts(c)
            HStack(spacing: 4) {
                if parts.isEmpty {
                    Text("Not reachable").foregroundStyle(.secondary)
                }
                ForEach(Array(parts.enumerated()), id: \.offset) { i, part in
                    if i > 0 { Text(verbatim: "·").foregroundStyle(.secondary) }
                    Text(part.text).foregroundStyle(part.ok ? .green : .secondary)
                }
            }
            .font(.caption2)
            .accessibilityElement(children: .combine)
        }
    }
}

enum ConnectionText {
    static func latency(_ d: Duration) -> String {
        let ms = max(1, Int((Double(d.components.seconds) * 1000 + Double(d.components.attoseconds) / 1e15).rounded()))
        return String(localized: "\(ms) ms")
    }

    static func direct(_ c: DesktopConnection) -> String {
        switch c.direct {
        case let .reachable(endpoint, rtt):
            if c.viaTailnet { return String(localized: "Direct: \(latency(rtt)) at its Tailscale address") }
            return String(localized: "Direct: \(latency(rtt)) at \(endpoint.host ?? "")")
        case .unreachable: return String(localized: "Direct: not reachable")
        case .noEndpoints: return String(localized: "Direct: no Tailscale address")
        case .off: return String(localized: "Direct: off in Settings")
        }
    }

    static func relay(_ p: RelayPresence) -> String {
        switch p {
        case .connected: String(localized: "Relay: desktop connected")
        case .notConnected: String(localized: "Relay: desktop not connected")
        case .unknown: String(localized: "Relay: reachable, desktop status unknown")
        case .relayDown: String(localized: "Relay: not reachable")
        case .noRelay: String(localized: "Relay: none")
        }
    }

    /// One relay of several (§6.8), named by its host.
    static func relay(_ p: RelayPresence, host: String) -> String {
        switch p {
        case .connected: String(localized: "Relay \(host): desktop connected")
        case .notConnected: String(localized: "Relay \(host): desktop not connected")
        case .unknown: String(localized: "Relay \(host): reachable, desktop status unknown")
        case .relayDown: String(localized: "Relay \(host): not reachable")
        case .noRelay: String(localized: "Relay: none")
        }
    }

    /// The parts of a desktop row's status line and whether each path works.
    /// The relay part uses the summary over all the desktop's relays.
    static func summaryParts(_ c: DesktopConnection) -> [(text: String, ok: Bool)] {
        var parts: [(text: String, ok: Bool)] = []
        if case let .reachable(_, l) = c.direct {
            parts.append((String(localized: "Direct ✓ \(latency(l))"), true))
        } else if c.direct == .unreachable {
            parts.append((String(localized: "Direct ✗"), false))
        }
        switch c.relay {
        case .connected: parts.append((String(localized: "Relay ✓"), true))
        case .notConnected, .relayDown: parts.append((String(localized: "Relay ✗"), false))
        case .unknown, .noRelay: break
        }
        return parts
    }

    static func lastSeen(_ a: DesktopActivity?) -> String {
        let request = a?.lastRequest.map { String(localized: "Last request \($0.formatted(.relative(presentation: .named)))") }
            ?? String(localized: "No requests yet")
        guard let delivered = a?.lastDelivery else { return request }
        let reply = a?.lastDeliveryViaRelay == true
            ? String(localized: "last reply \(delivered.formatted(.relative(presentation: .named))) via the relay")
            : String(localized: "last reply \(delivered.formatted(.relative(presentation: .named))) directly")
        return "\(request) · \(reply)"
    }
}
