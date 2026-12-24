import Foundation

/// A NextDNS profile used as Snatch's DoH upstream.
///
/// NextDNS certificates only cover `dns.nextdns.io`, not the resolver IPs, so unlike the
/// Quad9 and Cloudflare presets the DoH URL has to use a hostname. Resolving that hostname
/// can loop back into Snatch's own DNS proxy, so the proxy answers it itself with
/// NextDNS's anycast addresses (see `bootstrapResponse`).
public struct NextDNSProfile: Equatable, Sendable {
    public static let dohHost = "dns.nextdns.io"
    static let anycastIPv4 = ["45.90.28.0", "45.90.30.0"]
    static let anycastIPv6 = ["2a07:a8c0::", "2a07:a8c1::"]

    public let id: String
    /// Optional device name shown in the NextDNS logs, taken from a pasted DoH URL.
    public let deviceName: String?

    /// Accepts what the NextDNS setup page shows: a profile ID (`abc123`), a DoH URL
    /// (`https://dns.nextdns.io/abc123/My-Mac`), or a DoT hostname (`abc123.dns.nextdns.io`).
    public init?(_ input: String) {
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
        let dotSuffix = ".\(Self.dohHost)"

        let candidateID: String
        var device: String?
        if Self.isValidID(trimmed) {
            candidateID = trimmed
        } else if trimmed.lowercased().hasSuffix(dotSuffix) {
            candidateID = String(trimmed.dropLast(dotSuffix.count))
        } else {
            guard let url = URLComponents(string: trimmed.contains("://") ? trimmed : "https://\(trimmed)"),
                  url.scheme?.lowercased() == "https",
                  url.host?.lowercased() == Self.dohHost,
                  url.port == nil || url.port == 443 else { return nil }
            let parts = url.path.split(separator: "/").map(String.init)
            guard (1...2).contains(parts.count) else { return nil }
            candidateID = parts[0]
            device = parts.count == 2 ? parts[1] : nil
        }

        guard Self.isValidID(candidateID) else { return nil }
        self.id = candidateID.lowercased()
        self.deviceName = device
    }

    public var dohURL: String {
        var url = URLComponents()
        url.scheme = "https"
        url.host = Self.dohHost
        url.path = "/" + [id, deviceName].compactMap { $0 }.joined(separator: "/")
        return url.string ?? "https://\(Self.dohHost)/\(id)"
    }

    private static func isValidID(_ value: String) -> Bool {
        value.range(of: "^[A-Za-z0-9]{6}$", options: .regularExpression) != nil
    }

    /// Answers a lookup of `dns.nextdns.io` while it is the active DoH upstream.
    /// Returns nil for every other query, which then takes the normal path.
    public static func bootstrapResponse(for query: Data, domain: String, dns: DNSConfig) -> Data? {
        guard dns.enabled, dns.upstreamMode == .doh,
              RuleEngine.normalizeDomain(domain) == dohHost,
              URL(string: dns.dohURL)?.host?.lowercased() == dohHost else { return nil }
        return DNSWireParser.synthesizeAddressResponse(
            for: query,
            ipv4s: anycastIPv4,
            ipv6s: anycastIPv6,
            ttl: 300
        )
    }
}
