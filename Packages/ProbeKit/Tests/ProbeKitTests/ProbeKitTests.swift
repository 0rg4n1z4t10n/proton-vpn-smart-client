import Foundation
import XCTest
@testable import ProbeKit

final class ProbeKitTests: XCTestCase {
    let servers = """
    {"LogicalServers":[
      {"Name":"CH#1","ExitCountry":"CH","City":"Zurich","Status":1,"Tier":2,"Load":10,
       "Servers":[{"EntryIP":"127.0.0.1","Status":1,"X25519PublicKey":"not-a-key"}]},
      {"Name":"CH#2","ExitCountry":"CH","City":"Geneva","Status":1,"Tier":2,"Load":20,
       "Servers":[{"EntryIP":"127.0.0.1","Status":1,"X25519PublicKey":"not-a-key"}]},
      {"Name":"DE#1","ExitCountry":"DE","Status":1,"Tier":0,
       "Servers":[{"EntryIP":"127.0.0.1","Status":1,"X25519PublicKey":"not-a-key"}]}
    ]}
    """.data(using: .utf8)!

    func testVersion() {
        XCTAssertFalse(ProbeKit.version.isEmpty)
    }

    func testSampleSize() throws {
        let spec = ProbeSpec(filter: .init(countries: ["ch"]), request: .init(url: "https://example.com"))
        let s = try ProbeKit.sampleSize(spec: spec, serversJSON: servers)
        XCTAssertEqual(s.matching, 2)
        XCTAssertEqual(s.sample, 1) // 50% of 2
    }

    func testProtocolFilterEncodes() throws {
        let spec = ProbeSpec(filter: .init(countries: ["CH"], protocol: "openvpn-udp"), request: .init(url: "https://example.com"))
        let json = String(decoding: try JSONEncoder().encode(spec), as: UTF8.self)
        XCTAssertTrue(json.contains("\"protocol\":\"openvpn-udp\""))
        let s = try ProbeKit.sampleSize(spec: spec, serversJSON: servers)
        XCTAssertEqual(s.matching, 2) // no per-protocol entries: every protocol on EntryIP
    }

    func testRunReportsEachServer() async throws {
        // The keys are invalid, so every server fails, but the run must come
        // back ranked with an error per server.
        let spec = ProbeSpec(filter: .init(countries: ["CH"]), request: .init(url: "https://example.com"),
                             sample: .init(percent: 100))
        let key = Data(repeating: 1, count: 32).base64EncodedString()
        let res = try await ProbeKit.run(spec: spec, serversJSON: servers, privateKey: key)
        XCTAssertEqual(res.sampled, 2)
        XCTAssertNil(res.best)
        XCTAssertTrue(res.servers.allSatisfy { !$0.ok && $0.error != nil })
    }

    func testBadKeyThrows() async {
        let spec = ProbeSpec(filter: .init(countries: ["CH"]), request: .init(url: "https://example.com"))
        do {
            _ = try await ProbeKit.run(spec: spec, serversJSON: servers, privateKey: "short")
            XCTFail("expected an error")
        } catch let e as ProbeError {
            XCTAssertTrue(e.message.contains("private key"))
        } catch {
            XCTFail("unexpected \(error)")
        }
    }

    func testRoute() throws {
        let cfg = """
        {"sets":[
          {"name":"swiss","domains":["example.ch"],"probe":{"filter":{"countries":["CH"]},"request":{"url":"https://example.ch"}}},
          {"name":"rest","domains":["*"],"server":"DE#1","probe":{"request":{"url":"https://example.com"}}}
        ]}
        """.data(using: .utf8)!
        XCTAssertEqual(try ProbeKit.route(configJSON: cfg, host: "www.example.ch"), "swiss")
        XCTAssertEqual(try ProbeKit.route(configJSON: cfg, host: "other.org"), "rest")
    }
}
