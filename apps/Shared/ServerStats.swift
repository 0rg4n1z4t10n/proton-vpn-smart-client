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
    /// probe, live traffic, and a speed test.
    static func extras(probe: ProbeLine?, rate: TransferRate?, speed: SpeedResult?, testing: Bool) -> [String] {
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
        if testing {
            out.append("Testing speed…")
        } else if let t = speed {
            if t.error != nil, (t.downBps ?? 0) == 0 {
                out.append("Speed test failed")
            } else {
                out.append("Test ↓ \(Self.speed(t.downBps ?? 0)) ↑ \(Self.speed(t.upBps ?? 0))")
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

/// A load bar with its percentage under it.
struct LoadMeter: View {
    let load: Int
    var width: CGFloat = 40

    var body: some View {
        VStack(spacing: 2) {
            GeometryReader { g in
                ZStack(alignment: .leading) {
                    Capsule().fill(Color.secondary.opacity(0.2))
                    Capsule().fill(load < 60 ? Color.green : load < 85 ? Color.orange : Color.red)
                        .frame(width: g.size.width * CGFloat(min(max(load, 0), 100)) / 100)
                }
            }
            .frame(width: width, height: 4)
            Text("\(load)%")
                .font(.caption2.monospacedDigit())
                .foregroundStyle(.secondary)
        }
    }
}

/// The right side of a server row: extra stats, ping, then load (or why
/// the server can't be used).
struct ServerTrailing: View {
    let server: ServerInfo
    let current: Bool
    var ping: Double?
    var pinging = false
    var extras: [String] = []
    var meterWidth: CGFloat = 40

    var body: some View {
        HStack(spacing: 8) {
            ForEach(extras, id: \.self) { StatPill(text: $0, color: .teal) }
            if !server.online {
                Text("Offline").font(.caption).foregroundStyle(.secondary)
            } else if !server.inPlan {
                Image(systemName: "lock.fill").foregroundStyle(.secondary)
            } else {
                let p = ServerStats.ping(ping, pinging: pinging)
                StatPill(text: p.text, color: p.color)
                LoadMeter(load: server.load, width: meterWidth)
            }
            if current {
                Image(systemName: "checkmark").foregroundStyle(.green)
            }
        }
    }
}
