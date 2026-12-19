import Foundation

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

/// The stats line under a server's name.
enum ServerStats {
    static func line(server: ServerInfo, ping: Double?, probe: ProbeLine?, rate: TransferRate?, pinged: Bool,
                     speed: SpeedResult? = nil, testing: Bool = false) -> String {
        var parts: [String] = []
        if let c = server.city, !c.isEmpty { parts.append(c) }
        guard server.online else {
            parts.append("offline")
            return parts.joined(separator: " · ")
        }
        parts.append("\(server.load)% load")
        if let p = ping {
            parts.append("ping \(Int(p.rounded())) ms")
        } else {
            parts.append(pinged ? "ping —" : "ping …")
        }
        if let pr = probe {
            if pr.ok, let ms = pr.latencyMs {
                parts.append("probe \(Int(ms.rounded())) ms")
            } else if let st = pr.status {
                parts.append("probe HTTP \(st)")
            } else {
                parts.append("probe failed")
            }
        }
        if let r = rate {
            parts.append("now ↓ \(Self.speed(r.down)) ↑ \(Self.speed(r.up))")
        }
        if testing {
            parts.append("testing speed…")
        } else if let t = speed {
            if let e = t.error, (t.downBps ?? 0) == 0 {
                parts.append("speed test failed: \(e)")
            } else {
                parts.append("test ↓ \(Self.speed(t.downBps ?? 0)) ↑ \(Self.speed(t.upBps ?? 0))")
            }
        }
        return parts.joined(separator: " · ")
    }

    static func speed(_ bytesPerSecond: Double) -> String {
        let bits = bytesPerSecond * 8
        if bits >= 1_000_000 { return String(format: "%.1f Mb/s", bits / 1_000_000) }
        if bits >= 1_000 { return String(format: "%.0f kb/s", bits / 1_000) }
        return String(format: "%.0f b/s", bits)
    }
}
