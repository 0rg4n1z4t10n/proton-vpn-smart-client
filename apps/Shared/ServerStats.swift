import SwiftUI

// Labels for a server's features and stats, shared by every app.

/// Proton's server feature bits as short labels.
enum ServerFeature {
    static func of(_ bits: Int) -> [String] {
        var out: [String] = []
        if bits & 1 != 0 { out.append("Secure Core") }
        if bits & 2 != 0 { out.append("Tor") }
        if bits & 4 != 0 { out.append("P2P") }
        if bits & 8 != 0 { out.append("Streaming") }
        return out
    }
}

enum ServerStats {
    /// The ping pill's text and color: green under 60 ms, orange under
    /// 150 ms, red above, gray while unknown.
    static func ping(_ ms: Double?, pinging: Bool) -> (text: String, color: Color) {
        guard let ms else { return (pinging ? "…" : "—", .gray) }
        let color: Color = ms < 60 ? .green : ms < 150 ? .orange : .red
        return ("\(Int(ms.rounded())) ms", color)
    }

    /// Extra stats shown only when there is something to show: the last
    /// probe, live traffic, and the speed test (its result, or that it is
    /// queued or running).
    static func extras(probe: ProbeLine?, rate: TransferRate?, speed: SpeedResult?, state: SpeedState) -> [String] {
        var out: [String] = []
        if let pr = probe {
            if pr.ok, let ms = pr.latencyMs {
                out.append("Probe \(Int(ms.rounded())) ms")
            } else if let st = pr.status {
                out.append("Probe HTTP \(st)")
            } else {
                out.append("Probe failed")
            }
        }
        if let r = rate {
            out.append("Now ↓ \(Self.speed(r.down)) ↑ \(Self.speed(r.up))")
        }
        switch state {
        case .running:
            out.append("Testing speed…")
        case .queued:
            out.append("Speed test queued")
        case .idle:
            if let t = speed {
                if t.error != nil, (t.downBps ?? 0) == 0 {
                    out.append("Speed test failed")
                } else {
                    out.append("↓ \(Self.speed(t.downBps ?? 0)) ↑ \(Self.speed(t.upBps ?? 0))")
                }
            }
        }
        return out
    }

    static func speed(_ bytesPerSecond: Double) -> String {
        let bits = bytesPerSecond * 8
        if bits >= 1_000_000 { return String(format: "%.1f Mb/s", bits / 1_000_000) }
        if bits >= 1_000 { return String(format: "%.0f kb/s", bits / 1_000) }
        return String(format: "%.0f b/s", bits)
    }
}

/// A small colored capsule with text.
struct StatPill: View {
    let text: String
    var color: Color = .gray

    var body: some View {
        Text(text)
            .font(.caption2.monospacedDigit().weight(.medium))
            .foregroundStyle(color)
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(color.opacity(0.15), in: Capsule())
    }
}

/// Where a server stands in the speed test queue.
enum SpeedState: Equatable {
    case idle, queued, running
}

/// A load bar on the first line with its percentage under it, in the same
/// size and color as a server's city.
struct LoadMeter: View {
    let load: Int
    var width: CGFloat = 44

    var body: some View {
        VStack(spacing: 3) {
            GeometryReader { g in
                ZStack(alignment: .leading) {
                    Capsule().fill(Color.secondary.opacity(0.2))
                    Capsule().fill(load < 60 ? Color.green : load < 85 ? Color.orange : Color.red)
                        .frame(width: g.size.width * CGFloat(min(max(load, 0), 100)) / 100)
                }
            }
            .frame(width: width, height: 4)
            .frame(height: ServerTrailing.lineHeight)
            Text("\(load)%")
                .font(.caption.monospacedDigit())
                .foregroundStyle(.secondary)
        }
        .frame(width: width)
    }
}

/// The right side of a server row. Pills and the load bar share the first
/// line (the server's name); the load percentage sits under its bar, on
/// the city's line.
struct ServerTrailing: View {
    static let lineHeight: CGFloat = 20

    let server: ServerInfo
    let current: Bool
    var ping: Double?
    var pinging = false
    var extras: [String] = []
    var meterWidth: CGFloat = 44

    var body: some View {
        HStack(alignment: .top, spacing: 8) {
            ForEach(extras, id: \.self) {
                StatPill(text: $0, color: .teal).frame(height: Self.lineHeight)
            }
            if !server.online {
                Text("Offline").font(.caption).foregroundStyle(.secondary).frame(height: Self.lineHeight)
            } else if !server.inPlan {
                Image(systemName: "lock.fill").foregroundStyle(.secondary).frame(height: Self.lineHeight)
            } else {
                let p = ServerStats.ping(ping, pinging: pinging)
                StatPill(text: p.text, color: p.color).frame(height: Self.lineHeight)
                LoadMeter(load: server.load, width: meterWidth)
            }
            if current {
                Image(systemName: "checkmark").foregroundStyle(.green).frame(height: Self.lineHeight)
            }
        }
    }
}
