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

    func testRememberedProfileIsOptionalInConfig() throws {
        let old = try JSONCodec.makeDecoder().decode(DNSConfig.self, from: Data("{}".utf8))
        XCTAssertNil(old.nextDNSURL)

        var dns = DNSConfig()
        dns.nextDNSURL = "https://dns.nextdns.io/abc123"
        let decoded = try JSONCodec.makeDecoder().decode(DNSConfig.self, from: JSONCodec.makeEncoder().encode(dns))
        XCTAssertEqual(decoded, dns)
    }
}
