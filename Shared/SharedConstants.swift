import Foundation

public enum SharedConstants {
    public static let teamID = "7B8LDZ4NQU"
    public static let appBundleID = "com.grikomsn.snatch"
    public static let extensionBundleID = "com.grikomsn.snatch.network"
    public static var machServiceName: String {
        let build = (Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String) ?? "1"
        return "\(teamID).\(extensionBundleID).v\(build)"
    }
    public static let appGroupID = "\(teamID).\(appBundleID)"

    /// Full-entropy pending-flow ID ("flow-" + complete UUID, not a truncated prefix:
    /// 32-bit prefixes collide birthday-style and would overwrite a live pending group).
    public static func makePendingFlowID() -> String {
        "flow-\(UUID().uuidString.lowercased())"
    }

    public static let defaultMCPPort: UInt16 = 47717
    public static let defaultTCPPauseTimeout: Double = 25.0
    public static let defaultUDPPauseTimeout: Double = 8.0

    public static let maxConnectionLogEntries = 8192
    public static let maxDNSLogEntries = 8192
    public static let maxDNSCacheEntries = 8192
    public static let maxPendingPerProcess = 3
    public static let maxTotalPending = 20
    /// Telemetry batching cadence from System Extension -> Host App SQLite store.
    public static let telemetryBatchFlushSize = 100
    public static let telemetryBatchFlushInterval: TimeInterval = 1.5
    /// Cap on simultaneously tracked active flows for NEFilterReport byte accounting.
    public static let maxActiveFlowsTracked = 16_384
    /// Default SQLite retention windows and disk cap.
    public static let defaultRawRetentionDays = 30
    public static let defaultHourlyRetentionDays = 365
    public static let defaultMaxTelemetryDBBytes: Int64 = 512 * 1024 * 1024
    /// Cap on concurrent upstream DNS queries in flight (DoH/DoT/plain). Beyond
    /// this, queries fail fast instead of piling up tasks/connections unbounded.
    public static let maxConcurrentUpstreamDNS = 32
    /// Largest regular file `snatch_inspect_process` will read/hash (2 GiB).
    public static let maxBinaryInspectBytes: Int64 = 2_147_483_648
    /// Largest binary hashed automatically on the hot ProcessInspector path (100 MiB).
    public static let maxHotPathBinaryHashBytes: Int64 = 100 * 1024 * 1024
    /// Largest `snatch_decide_batch` item count accepted in one MCP call.
    public static let maxDecideBatchItems = 100

    /// Kernel-enforced code signing requirement for XPC clients connecting to the System Extension.
    public static let hostAppCodeSigningRequirement =
        "anchor apple generic and identifier \"\(appBundleID)\" and certificate leaf[subject.OU] = \"\(teamID)\""
}
