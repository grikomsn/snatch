import Foundation

/// A NextDNS profile used as Snatch's DoH upstream. The URL has to use the hostname, because
/// NextDNS certificates don't cover its resolver IPs.
public struct NextDNSProfile: Equatable, Sendable {
    public static let dohHost = "dns.nextdns.io"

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
}
