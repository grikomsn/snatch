import Foundation

/// The parts of `tailscale status --json` that Snatch shows in the panel and in `snatch_status`.
public struct TailscaleStatus: Equatable, Sendable {
    public struct ExitNode: Equatable, Identifiable, Sendable {
        /// Tailscale IP, which is also what `tailscale set --exit-node` takes.
        public let id: String
        public let name: String
        public let isOnline: Bool
        public let isActive: Bool
        /// Set for Mullvad exit nodes, nil for the tailnet's own.
        public let country: String?
        public let city: String?
    }

    public let backendState: String
    public let exitNodes: [ExitNode]

    public var isRunning: Bool { backendState == "Running" }
    public var activeExitNode: ExitNode? { exitNodes.first(where: \.isActive) }

    public init?(statusJSONData: Data) {
        guard let root = try? JSONSerialization.jsonObject(with: statusJSONData) as? [String: Any],
              let state = root["BackendState"] as? String else { return nil }
        backendState = state

        let peers = (root["Peer"] as? [String: Any] ?? [:]).values.compactMap { $0 as? [String: Any] }
        exitNodes = peers.compactMap { peer -> ExitNode? in
            let isActive = peer["ExitNode"] as? Bool ?? false
            guard isActive || peer["ExitNodeOption"] as? Bool == true,
                  let ip = (peer["TailscaleIPs"] as? [String])?.first else { return nil }
            let dnsLabel = (peer["DNSName"] as? String)?.split(separator: ".").first.map(String.init)
            let location = peer["Location"] as? [String: Any]
            return ExitNode(
                id: ip,
                name: dnsLabel ?? peer["HostName"] as? String ?? ip,
                isOnline: peer["Online"] as? Bool ?? false,
                isActive: isActive,
                country: location?["Country"] as? String,
                city: location?["City"] as? String
            )
        }
        .sorted { ($0.country ?? "", $0.city ?? "", $0.name) < ($1.country ?? "", $1.city ?? "", $1.name) }
    }

    /// Payload for the `tailscale` key of `snatch_status`.
    public func dictionary(splitDNSDomains: [String]) -> [String: Any] {
        var out: [String: Any] = [
            "state": backendState,
            "exit_nodes_available": exitNodes.count,
            "split_dns_domains": splitDNSDomains
        ]
        if let active = activeExitNode {
            out["exit_node"] = ["name": active.name, "ip": active.id, "online": active.isOnline]
        }
        return out
    }
}

public enum TailscaleSplitDNSParser {
    /// Parses `tailscale dns status --json` into the domains the tailnet sends to its own
    /// nameservers. Empty when this Mac doesn't accept Tailscale DNS. `ts.net` is left out
    /// because Snatch already passes it through.
    public static func parse(dnsStatusJSONData: Data) -> [String] {
        guard let root = try? JSONSerialization.jsonObject(with: dnsStatusJSONData) as? [String: Any],
              root["TailscaleDNS"] as? Bool == true,
              let routes = root["SplitDNSRoutes"] as? [String: Any] else { return [] }
        return routes.keys
            .map { $0.trimmingCharacters(in: CharacterSet(charactersIn: ". ")).lowercased() }
            .filter { !$0.isEmpty && $0 != "ts.net" && !$0.hasSuffix(".ts.net") }
            .sorted()
    }
}
