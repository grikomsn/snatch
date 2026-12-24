import XCTest

final class NextDNSTests: XCTestCase {
    func testParsesEveryFormShownOnTheSetupPage() {
        for input in ["abc123", " ABC123\n", "https://dns.nextdns.io/abc123", "dns.nextdns.io/abc123/", "abc123.dns.nextdns.io"] {
            XCTAssertEqual(NextDNSProfile(input)?.dohURL, "https://dns.nextdns.io/abc123", input)
        }
    }

    func testDeviceNameSurvivesARoundTrip() throws {
        let profile = try XCTUnwrap(NextDNSProfile("https://dns.nextdns.io/abc123/My%20Mac"))
        XCTAssertEqual(profile.deviceName, "My Mac")
        XCTAssertEqual(profile.dohURL, "https://dns.nextdns.io/abc123/My%20Mac")
        XCTAssertEqual(NextDNSProfile(profile.dohURL), profile)
    }

    func testRejectsOtherInput() {
        for input in [
            "", "abc", "abc1234", "abc-12", "http://dns.nextdns.io/abc123", "https://dns.nextdns.io",
            "https://dns.nextdns.io/dns-query", "https://example.com/abc123",
            "https://dns.nextdns.io.example.com/abc123", "https://dns.nextdns.io:8443/abc123"
        ] {
            XCTAssertNil(NextDNSProfile(input), input)
        }
    }

    func testBootstrapAnswersOnlyTheActiveUpstreamHost() throws {
        let dns = DNSConfig(dohURL: "https://dns.nextdns.io/abc123")
        func answers(_ domain: String, _ qtype: UInt8, _ dns: DNSConfig) -> [String]? {
            NextDNSProfile.bootstrapResponse(for: query(domain, qtype), domain: domain, dns: dns)
                .map { DNSWireParser.parseAnswerIPs(from: $0).map(\.ip) }
        }

        XCTAssertEqual(answers("dns.nextdns.io", 1, dns), ["45.90.28.0", "45.90.30.0"])
        XCTAssertEqual(answers("DNS.NextDNS.io", 28, dns)?.count, 2)
        XCTAssertEqual(answers("dns.nextdns.io", 65, dns), [], "HTTPS records get an empty answer")

        XCTAssertNil(answers("example.com", 1, dns))
        XCTAssertNil(answers("my.nextdns.io", 1, dns))
        XCTAssertNil(answers("dns.nextdns.io", 1, DNSConfig()), "Quad9 is active")
        XCTAssertNil(answers("dns.nextdns.io", 1, DNSConfig(upstreamMode: .system, dohURL: dns.dohURL)))
        XCTAssertNil(answers("dns.nextdns.io", 1, DNSConfig(enabled: false, dohURL: dns.dohURL)))
    }

    func testRememberedProfileIsOptionalInConfig() throws {
        let old = try JSONCodec.makeDecoder().decode(DNSConfig.self, from: Data("{}".utf8))
        XCTAssertNil(old.nextDNSURL)

        var dns = DNSConfig()
        dns.nextDNSURL = "https://dns.nextdns.io/abc123"
        let decoded = try JSONCodec.makeDecoder().decode(DNSConfig.self, from: JSONCodec.makeEncoder().encode(dns))
        XCTAssertEqual(decoded, dns)
    }

    private func query(_ domain: String, _ qtype: UInt8) -> Data {
        var packet: [UInt8] = [0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]
        for label in domain.split(separator: ".") {
            packet.append(UInt8(label.utf8.count))
            packet.append(contentsOf: label.utf8)
        }
        return Data(packet + [0, 0, qtype, 0, 1])
    }
}
