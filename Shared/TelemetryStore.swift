import Foundation
import SQLite3
import os.log

private let sqliteTransient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

// MARK: - Query & Report Structs

public struct ConnectionQueryFilter: Sendable {
    public var since: Date?
    public var until: Date?
    public var process: String?
    public var signingID: String?
    public var teamID: String?
    public var host: String?
    public var domain: String?
    public var ip: String?
    public var port: UInt16?
    public var networkProtocol: String?
    public var direction: String?
    public var action: String?
    public var reason: String?
    public var ja4: String?
    public var minBytesOut: Int64?
    public var minBytesIn: Int64?
    public var rawIPOnly: Bool
    public var suspiciousOnly: Bool
    public var sortBy: String // timestamp | bytes_out | bytes_in | duration
    public var limit: Int
    public var offset: Int

    public init(
        since: Date? = nil,
        until: Date? = nil,
        process: String? = nil,
        signingID: String? = nil,
        teamID: String? = nil,
        host: String? = nil,
        domain: String? = nil,
        ip: String? = nil,
        port: UInt16? = nil,
        networkProtocol: String? = nil,
        direction: String? = nil,
        action: String? = nil,
        reason: String? = nil,
        ja4: String? = nil,
        minBytesOut: Int64? = nil,
        minBytesIn: Int64? = nil,
        rawIPOnly: Bool = false,
        suspiciousOnly: Bool = false,
        sortBy: String = "timestamp",
        limit: Int = 100,
        offset: Int = 0
    ) {
        self.since = since
        self.until = until
        self.process = process
        self.signingID = signingID
        self.teamID = teamID
        self.host = host
        self.domain = domain
        self.ip = ip
        self.port = port
        self.networkProtocol = networkProtocol
        self.direction = direction
        self.action = action
        self.reason = reason
        self.ja4 = ja4
        self.minBytesOut = minBytesOut
        self.minBytesIn = minBytesIn
        self.rawIPOnly = rawIPOnly
        self.suspiciousOnly = suspiciousOnly
        self.sortBy = sortBy
        self.limit = min(max(limit, 1), 500)
        self.offset = max(offset, 0)
    }
}

public struct DNSQueryFilter: Sendable {
    public var since: Date?
    public var until: Date?
    public var domain: String?
    public var process: String?
    public var qtype: String?
    public var rcode: String?
    public var action: String?
    public var minEntropy: Double?
    public var minLabelLength: Int?
    public var nxdomainOnly: Bool
    public var limit: Int
    public var offset: Int

    public init(
        since: Date? = nil,
        until: Date? = nil,
        domain: String? = nil,
        process: String? = nil,
        qtype: String? = nil,
        rcode: String? = nil,
        action: String? = nil,
        minEntropy: Double? = nil,
        minLabelLength: Int? = nil,
        nxdomainOnly: Bool = false,
        limit: Int = 100,
        offset: Int = 0
    ) {
        self.since = since
        self.until = until
        self.domain = domain
        self.process = process
        self.qtype = qtype
        self.rcode = rcode
        self.action = action
        self.minEntropy = minEntropy
        self.minLabelLength = minLabelLength
        self.nxdomainOnly = nxdomainOnly
        self.limit = min(max(limit, 1), 500)
        self.offset = max(offset, 0)
    }
}

public struct TrafficSummaryQuery: Sendable {
    public var since: Date
    public var until: Date
    public var groupBy: String // process | domain | ip | port | hour | day
    public var process: String?
    public var domain: String?
    public var action: String?
    public var direction: String?
    public var sortBy: String // bytes_out | bytes_in | total_bytes | connects | denies | last_seen
    public var limit: Int

    public init(
        since: Date,
        until: Date = Date(),
        groupBy: String = "process",
        process: String? = nil,
        domain: String? = nil,
        action: String? = nil,
        direction: String? = nil,
        sortBy: String = "total_bytes",
        limit: Int = 50
    ) {
        self.since = since
        self.until = until
        self.groupBy = groupBy
        self.process = process
        self.domain = domain
        self.action = action
        self.direction = direction
        self.sortBy = sortBy
        self.limit = min(max(limit, 1), 200)
    }
}

public struct AnomalyQuery: Sendable {
    public var since: Date
    public var until: Date
    public var categories: Set<String>? // nil = all
    public var minExfilBytes: Int64
    public var minBeaconHits: Int
    public var limitPerCategory: Int

    public static let allCategories: Set<String> = [
        "first_seen", "exfiltration", "beaconing", "dns_tunneling", "dns_bypass",
        "binary_drift", "suspicious_procs", "port_scan", "deny_bursts", "inbound"
    ]

    public init(
        since: Date = Date().addingTimeInterval(-86_400),
        until: Date = Date(),
        categories: Set<String>? = nil,
        minExfilBytes: Int64 = 5 * 1024 * 1024, // 5 MiB default
        minBeaconHits: Int = 6,
        limitPerCategory: Int = 25
    ) {
        self.since = since
        self.until = until
        self.categories = categories
        self.minExfilBytes = max(1024, minExfilBytes)
        self.minBeaconHits = max(4, minBeaconHits)
        self.limitPerCategory = min(max(limitPerCategory, 1), 100)
    }
}

public struct TelemetryDBStats: Codable, Sendable {
    public var path: String
    public var sizeBytes: Int64
    public var maxSizeBytes: Int64
    public var rawRetentionDays: Int
    public var hourlyRetentionDays: Int
    public var flowCount: Int64
    public var dnsCount: Int64
    public var hourlyTrafficRows: Int64
    public var hourlyDNSRows: Int64
    public var processCount: Int64
    public var seenPairsCount: Int64
    public var binarySightingsCount: Int64
    public var oldestFlowAt: Date?
    public var newestFlowAt: Date?
    public var oldestDNSAt: Date?
    public var newestDNSAt: Date?
    public var oldestHourlyAt: Date?
    public var totalBytesOutRecorded: Int64
    public var totalBytesInRecorded: Int64
}

// MARK: - Persistent SQLite WAL Telemetry Store

/// Persistent 3-tier SQLite (WAL mode) telemetry store owned by SnatchApp:
/// - Hot forensic tables (`flows`, `dns_queries`): 30-day default retention
/// - Warm hourly rollups (`traffic_hourly`, `dns_hourly`): 365-day retention (Little Snitch parity)
/// - Indefinite novelty & integrity baselines (`seen_pairs`, `binary_sightings`)
public final class TelemetryStore {
    private static let logger = Logger(subsystem: SharedConstants.appBundleID, category: "telemetry-db")
    public let databaseURL: URL
    private let rawRetentionDays: Int
    private let hourlyRetentionDays: Int
    private let maxSizeBytes: Int64

    private let queue = DispatchQueue(label: "dev.drcmda.snatch.telemetry-db", qos: .utility)
    private var db: OpaquePointer?
    private var processIDCache: [String: Int64] = [:]

    /// Known public DoH/DoT resolver endpoints for detecting DNS-bypassing apps.
    private static let knownPublicDNSIPs: Set<String> = [
        "1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001",
        "8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844",
        "9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9",
        "208.67.222.222", "208.67.220.220", "94.140.14.14", "94.140.15.15"
    ]
    private static let knownDoHDomains: Set<String> = [
        "dns.google", "dns.google.com", "cloudflare-dns.com", "mozilla.cloudflare-dns.com",
        "one.one.one.one", "dns.quad9.net", "doh.opendns.com", "dns.nextdns.io",
        "dns.adguard.com", "dns.adguard-dns.com", "doh.cleanbrowsing.org"
    ]

    public init(
        databaseURL: URL? = nil,
        rawRetentionDays: Int = SharedConstants.defaultRawRetentionDays,
        hourlyRetentionDays: Int = SharedConstants.defaultHourlyRetentionDays,
        maxSizeBytes: Int64 = SharedConstants.defaultMaxTelemetryDBBytes
    ) {
        let url = databaseURL ?? FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".config", isDirectory: true)
            .appendingPathComponent("snatch", isDirectory: true)
            .appendingPathComponent("telemetry.db")
        self.databaseURL = url
        self.rawRetentionDays = max(1, rawRetentionDays)
        self.hourlyRetentionDays = max(self.rawRetentionDays, hourlyRetentionDays)
        self.maxSizeBytes = max(16 * 1024 * 1024, maxSizeBytes)

        let dir = url.deletingLastPathComponent()
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])

        queue.sync {
            openAndInitializeLocked()
        }
    }

    deinit {
        queue.sync {
            if let db {
                sqlite3_close_v2(db)
                self.db = nil
            }
        }
    }

    // MARK: - Initialization & Schema

    private func openAndInitializeLocked() {
        var handle: OpaquePointer?
        let flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX
        let rc = sqlite3_open_v2(databaseURL.path, &handle, flags, nil)
        guard rc == SQLITE_OK, let handle else {
            let msg = handle.flatMap { String(cString: sqlite3_errmsg($0)) } ?? "code \(rc)"
            Self.logger.error("Failed to open telemetry SQLite DB at \(self.databaseURL.path, privacy: .public): \(msg, privacy: .public)")
            if let handle { sqlite3_close_v2(handle) }
            return
        }
        self.db = handle
        chmod(databaseURL.path, 0o600)

        execLocked("PRAGMA journal_mode = WAL;")
        execLocked("PRAGMA synchronous = NORMAL;")
        execLocked("PRAGMA auto_vacuum = INCREMENTAL;")
        execLocked("PRAGMA foreign_keys = ON;")
        execLocked("PRAGMA busy_timeout = 5000;")
        execLocked("PRAGMA temp_store = MEMORY;")

        let schema = """
        CREATE TABLE IF NOT EXISTS meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS processes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            stable_key TEXT NOT NULL UNIQUE,
            path TEXT NOT NULL,
            name TEXT NOT NULL,
            bundle_id TEXT,
            signing_id TEXT,
            team_id TEXT,
            is_platform_binary INTEGER NOT NULL DEFAULT 0,
            is_ad_hoc_signed INTEGER NOT NULL DEFAULT 0,
            uid INTEGER,
            first_seen REAL NOT NULL,
            last_seen REAL NOT NULL,
            last_sha256 TEXT,
            last_ancestry TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_processes_name ON processes(name);
        CREATE INDEX IF NOT EXISTS idx_processes_signing ON processes(signing_id);

        CREATE TABLE IF NOT EXISTS flows (
            id TEXT PRIMARY KEY,
            flow_id TEXT,
            ts REAL NOT NULL,
            closed_at REAL,
            duration_ms INTEGER,
            process_id INTEGER NOT NULL REFERENCES processes(id),
            pid INTEGER NOT NULL,
            parent_name TEXT,
            parent_path TEXT,
            responsible_path TEXT,
            ancestry TEXT,
            command_line TEXT,
            binary_sha256 TEXT,
            direction TEXT NOT NULL DEFAULT 'outbound',
            local_port INTEGER,
            remote_ip TEXT NOT NULL,
            remote_hostname TEXT,
            registrable_domain TEXT,
            hostname_source TEXT,
            dns_correlated TEXT,
            remote_port INTEGER NOT NULL,
            protocol TEXT NOT NULL,
            action TEXT NOT NULL,
            matched_rule_id TEXT,
            reason TEXT,
            state TEXT NOT NULL DEFAULT 'recorded',
            via_vpn INTEGER NOT NULL DEFAULT 0,
            bytes_out INTEGER NOT NULL DEFAULT 0,
            bytes_in INTEGER NOT NULL DEFAULT 0,
            tls_version TEXT,
            tls_alpn TEXT,
            ja4 TEXT,
            http_method TEXT,
            http_path TEXT,
            http_user_agent TEXT,
            protocol_hint TEXT,
            protocol_banner TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_flows_ts ON flows(ts DESC);
        CREATE INDEX IF NOT EXISTS idx_flows_flow_id ON flows(flow_id);
        CREATE INDEX IF NOT EXISTS idx_flows_proc_ts ON flows(process_id, ts DESC);
        CREATE INDEX IF NOT EXISTS idx_flows_domain_ts ON flows(registrable_domain, ts DESC);
        CREATE INDEX IF NOT EXISTS idx_flows_ip_ts ON flows(remote_ip, ts DESC);
        CREATE INDEX IF NOT EXISTS idx_flows_action_ts ON flows(action, ts DESC);
        CREATE INDEX IF NOT EXISTS idx_flows_bytes_out ON flows(bytes_out DESC);
        CREATE INDEX IF NOT EXISTS idx_flows_dir_ts ON flows(direction, ts DESC);

        CREATE TABLE IF NOT EXISTS dns_queries (
            id TEXT PRIMARY KEY,
            ts REAL NOT NULL,
            process_id INTEGER REFERENCES processes(id),
            pid INTEGER,
            domain TEXT NOT NULL,
            registrable_domain TEXT NOT NULL,
            query_type TEXT NOT NULL,
            action TEXT NOT NULL,
            rcode TEXT,
            upstream TEXT,
            resolved_ips TEXT,
            cnames TEXT,
            min_ttl INTEGER,
            latency_ms REAL NOT NULL DEFAULT 0,
            query_bytes INTEGER,
            response_bytes INTEGER,
            subdomain_entropy REAL,
            max_label_length INTEGER,
            label_count INTEGER
        );
        CREATE INDEX IF NOT EXISTS idx_dns_ts ON dns_queries(ts DESC);
        CREATE INDEX IF NOT EXISTS idx_dns_domain_ts ON dns_queries(domain, ts DESC);
        CREATE INDEX IF NOT EXISTS idx_dns_reg_ts ON dns_queries(registrable_domain, ts DESC);
        CREATE INDEX IF NOT EXISTS idx_dns_proc_ts ON dns_queries(process_id, ts DESC);
        CREATE INDEX IF NOT EXISTS idx_dns_action_ts ON dns_queries(action, ts DESC);
        CREATE INDEX IF NOT EXISTS idx_dns_rcode_ts ON dns_queries(rcode, ts DESC);
        CREATE INDEX IF NOT EXISTS idx_dns_entropy ON dns_queries(subdomain_entropy DESC);

        CREATE TABLE IF NOT EXISTS traffic_hourly (
            hour_bucket INTEGER NOT NULL,
            process_id INTEGER NOT NULL REFERENCES processes(id),
            registrable_domain TEXT NOT NULL,
            remote_port INTEGER NOT NULL,
            protocol TEXT NOT NULL,
            direction TEXT NOT NULL,
            action TEXT NOT NULL,
            connect_count INTEGER NOT NULL DEFAULT 0,
            deny_count INTEGER NOT NULL DEFAULT 0,
            bytes_out INTEGER NOT NULL DEFAULT 0,
            bytes_in INTEGER NOT NULL DEFAULT 0,
            first_seen REAL NOT NULL,
            last_seen REAL NOT NULL,
            PRIMARY KEY (hour_bucket, process_id, registrable_domain, remote_port, protocol, direction, action)
        );
        CREATE INDEX IF NOT EXISTS idx_traffic_hourly_bucket ON traffic_hourly(hour_bucket DESC);
        CREATE INDEX IF NOT EXISTS idx_traffic_hourly_domain ON traffic_hourly(registrable_domain, hour_bucket DESC);

        CREATE TABLE IF NOT EXISTS dns_hourly (
            hour_bucket INTEGER NOT NULL,
            process_id INTEGER NOT NULL DEFAULT 0,
            registrable_domain TEXT NOT NULL,
            query_count INTEGER NOT NULL DEFAULT 0,
            blocked_count INTEGER NOT NULL DEFAULT 0,
            nxdomain_count INTEGER NOT NULL DEFAULT 0,
            max_entropy REAL NOT NULL DEFAULT 0,
            PRIMARY KEY (hour_bucket, process_id, registrable_domain)
        );
        CREATE INDEX IF NOT EXISTS idx_dns_hourly_bucket ON dns_hourly(hour_bucket DESC);

        CREATE TABLE IF NOT EXISTS seen_pairs (
            process_stable_key TEXT NOT NULL,
            target_domain TEXT NOT NULL,
            first_seen REAL NOT NULL,
            last_seen REAL NOT NULL,
            total_connects INTEGER NOT NULL DEFAULT 0,
            total_denies INTEGER NOT NULL DEFAULT 0,
            total_bytes_out INTEGER NOT NULL DEFAULT 0,
            total_bytes_in INTEGER NOT NULL DEFAULT 0,
            ports_seen TEXT NOT NULL DEFAULT '',
            ja4_seen TEXT NOT NULL DEFAULT '',
            PRIMARY KEY (process_stable_key, target_domain)
        );
        CREATE INDEX IF NOT EXISTS idx_seen_pairs_first ON seen_pairs(first_seen DESC);
        CREATE INDEX IF NOT EXISTS idx_seen_pairs_target ON seen_pairs(target_domain);

        CREATE TABLE IF NOT EXISTS binary_sightings (
            path TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            signing_id TEXT NOT NULL DEFAULT '',
            team_id TEXT NOT NULL DEFAULT '',
            is_ad_hoc INTEGER NOT NULL DEFAULT 0,
            first_seen REAL NOT NULL,
            last_seen REAL NOT NULL,
            sighting_count INTEGER NOT NULL DEFAULT 1,
            PRIMARY KEY (path, sha256, signing_id, team_id)
        );
        CREATE INDEX IF NOT EXISTS idx_binary_sightings_path ON binary_sightings(path);
        CREATE INDEX IF NOT EXISTS idx_binary_sightings_last ON binary_sightings(last_seen DESC);
        """

        execLocked(schema)
        execLocked("INSERT OR IGNORE INTO meta (key, value) VALUES ('schema_version', '1');")
    }

    @discardableResult
    private func execLocked(_ sql: String) -> Bool {
        guard let db else { return false }
        var errMsg: UnsafeMutablePointer<CChar>?
        let rc = sqlite3_exec(db, sql, nil, nil, &errMsg)
        if rc != SQLITE_OK {
            let msg = errMsg.map { String(cString: $0) } ?? "code \(rc)"
            if let errMsg { sqlite3_free(errMsg) }
            Self.logger.error("SQLite exec error: \(msg, privacy: .public)")
            return false
        }
        return true
    }

    // MARK: - Ingestion (Transactional Batch Write)

    public func ingestBatch(_ batch: TelemetryBatch) {
        guard !batch.isEmpty else { return }
        queue.sync {
            guard db != nil else { return }
            execLocked("BEGIN IMMEDIATE;")
            for conn in batch.connections {
                insertConnectionLocked(conn)
            }
            for upd in batch.flowUpdates {
                applyFlowReportUpdateLocked(upd)
            }
            for dns in batch.dnsEntries {
                insertDNSLocked(dns)
            }
            execLocked("COMMIT;")
        }
    }

    public func recordConnection(_ event: ConnectionEvent) {
        ingestBatch(TelemetryBatch(connections: [event]))
    }

    public func recordDNS(_ entry: DNSLogEntry) {
        ingestBatch(TelemetryBatch(dnsEntries: [entry]))
    }

    public func applyFlowUpdate(_ update: FlowReportUpdate) {
        ingestBatch(TelemetryBatch(flowUpdates: [update]))
    }

    private func upsertProcessLocked(_ proc: ProcessIdentity, at ts: Double) -> Int64 {
        let key = proc.stableKey
        let ancestryJSON: String? = proc.ancestry.flatMap { arr in
            guard !arr.isEmpty, let d = try? JSONSerialization.data(withJSONObject: arr) else { return nil }
            return String(data: d, encoding: .utf8)
        }

        if let sha = proc.binarySHA256, !sha.isEmpty, !proc.path.hasPrefix("<pid:") {
            upsertBinarySightingLocked(
                path: proc.path,
                sha256: sha,
                signingID: proc.signingID ?? "",
                teamID: proc.teamID ?? "",
                isAdHoc: proc.isAdHocSigned,
                ts: ts
            )
        }

        let sql = """
        INSERT INTO processes (
            stable_key, path, name, bundle_id, signing_id, team_id,
            is_platform_binary, is_ad_hoc_signed, uid, first_seen, last_seen, last_sha256, last_ancestry
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10, ?11, ?12)
        ON CONFLICT(stable_key) DO UPDATE SET
            path = excluded.path,
            name = excluded.name,
            bundle_id = COALESCE(excluded.bundle_id, processes.bundle_id),
            signing_id = COALESCE(excluded.signing_id, processes.signing_id),
            team_id = COALESCE(excluded.team_id, processes.team_id),
            is_platform_binary = excluded.is_platform_binary,
            is_ad_hoc_signed = excluded.is_ad_hoc_signed,
            uid = COALESCE(excluded.uid, processes.uid),
            last_seen = MAX(processes.last_seen, excluded.last_seen),
            last_sha256 = COALESCE(excluded.last_sha256, processes.last_sha256),
            last_ancestry = COALESCE(excluded.last_ancestry, processes.last_ancestry);
        """
        if let stmt = prepareLocked(sql) {
            defer { sqlite3_finalize(stmt) }
            bindText(stmt, 1, key)
            bindText(stmt, 2, proc.path)
            bindText(stmt, 3, proc.name)
            bindOptText(stmt, 4, proc.bundleID)
            bindOptText(stmt, 5, proc.signingID)
            bindOptText(stmt, 6, proc.teamID)
            sqlite3_bind_int(stmt, 7, proc.isPlatformBinary ? 1 : 0)
            sqlite3_bind_int(stmt, 8, proc.isAdHocSigned ? 1 : 0)
            if let uid = proc.uid {
                sqlite3_bind_int64(stmt, 9, Int64(uid))
            } else {
                sqlite3_bind_null(stmt, 9)
            }
            sqlite3_bind_double(stmt, 10, ts)
            bindOptText(stmt, 11, proc.binarySHA256)
            bindOptText(stmt, 12, ancestryJSON)
            sqlite3_step(stmt)
        }

        if let cached = processIDCache[key] {
            return cached
        }
        if let stmt = prepareLocked("SELECT id FROM processes WHERE stable_key = ?1 LIMIT 1;") {
            defer { sqlite3_finalize(stmt) }
            bindText(stmt, 1, key)
            if sqlite3_step(stmt) == SQLITE_ROW {
                let id = sqlite3_column_int64(stmt, 0)
                if processIDCache.count > 4096 { processIDCache.removeAll(keepingCapacity: true) }
                processIDCache[key] = id
                return id
            }
        }
        return 0
    }

    private func upsertBinarySightingLocked(
        path: String,
        sha256: String,
        signingID: String,
        teamID: String,
        isAdHoc: Bool,
        ts: Double
    ) {
        let sql = """
        INSERT INTO binary_sightings (path, sha256, signing_id, team_id, is_ad_hoc, first_seen, last_seen, sighting_count)
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6, 1)
        ON CONFLICT(path, sha256, signing_id, team_id) DO UPDATE SET
            last_seen = MAX(binary_sightings.last_seen, excluded.last_seen),
            sighting_count = binary_sightings.sighting_count + 1;
        """
        guard let stmt = prepareLocked(sql) else { return }
        defer { sqlite3_finalize(stmt) }
        bindText(stmt, 1, path)
        bindText(stmt, 2, sha256)
        bindText(stmt, 3, signingID)
        bindText(stmt, 4, teamID)
        sqlite3_bind_int(stmt, 5, isAdHoc ? 1 : 0)
        sqlite3_bind_double(stmt, 6, ts)
        sqlite3_step(stmt)
    }

    private func insertConnectionLocked(_ event: ConnectionEvent) {
        let ts = event.timestamp.timeIntervalSince1970
        let procID = upsertProcessLocked(event.process, at: ts)
        guard procID > 0 else { return }

        let regDomain: String? = event.remoteHostname.map { RuleEngine.registrableDomainName(for: $0) }
        let targetForRollup = regDomain ?? event.remoteIP
        let ancestryJSON: String? = event.process.ancestry.flatMap { arr in
            guard !arr.isEmpty, let d = try? JSONSerialization.data(withJSONObject: arr) else { return nil }
            return String(data: d, encoding: .utf8)
        }

        let sql = """
        INSERT OR IGNORE INTO flows (
            id, flow_id, ts, closed_at, duration_ms, process_id, pid,
            parent_name, parent_path, responsible_path, ancestry, command_line, binary_sha256,
            direction, local_port, remote_ip, remote_hostname, registrable_domain,
            hostname_source, dns_correlated, remote_port, protocol, action, matched_rule_id,
            reason, state, via_vpn, bytes_out, bytes_in,
            tls_version, tls_alpn, ja4, http_method, http_path, http_user_agent,
            protocol_hint, protocol_banner
        ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7,
            ?8, ?9, ?10, ?11, ?12, ?13,
            ?14, ?15, ?16, ?17, ?18,
            ?19, ?20, ?21, ?22, ?23, ?24,
            ?25, ?26, ?27, ?28, ?29,
            ?30, ?31, ?32, ?33, ?34, ?35,
            ?36, ?37
        );
        """
        var inserted = false
        if let stmt = prepareLocked(sql) {
            defer { sqlite3_finalize(stmt) }
            bindText(stmt, 1, event.id.uuidString)
            bindOptText(stmt, 2, event.flowID?.uuidString)
            sqlite3_bind_double(stmt, 3, ts)
            if let closed = event.closedAt {
                sqlite3_bind_double(stmt, 4, closed.timeIntervalSince1970)
            } else {
                sqlite3_bind_null(stmt, 4)
            }
            if let dur = event.durationMs {
                sqlite3_bind_int64(stmt, 5, dur)
            } else {
                sqlite3_bind_null(stmt, 5)
            }
            sqlite3_bind_int64(stmt, 6, procID)
            sqlite3_bind_int(stmt, 7, event.process.pid)
            bindOptText(stmt, 8, event.process.parentName)
            bindOptText(stmt, 9, event.process.parentPath)
            bindOptText(stmt, 10, event.process.responsiblePath)
            bindOptText(stmt, 11, ancestryJSON)
            bindOptText(stmt, 12, event.process.commandLine)
            bindOptText(stmt, 13, event.process.binarySHA256)
            bindText(stmt, 14, event.direction)
            if let lp = event.localPort {
                sqlite3_bind_int(stmt, 15, Int32(lp))
            } else {
                sqlite3_bind_null(stmt, 15)
            }
            bindText(stmt, 16, event.remoteIP)
            bindOptText(stmt, 17, event.remoteHostname)
            bindOptText(stmt, 18, regDomain)
            bindOptText(stmt, 19, event.hostnameSource)
            bindOptText(stmt, 20, event.dnsCorrelated)
            sqlite3_bind_int(stmt, 21, Int32(event.remotePort))
            bindText(stmt, 22, event.networkProtocol)
            bindText(stmt, 23, event.action)
            bindOptText(stmt, 24, event.matchedRuleID?.uuidString)
            bindOptText(stmt, 25, event.reason)
            bindText(stmt, 26, event.state)
            sqlite3_bind_int(stmt, 27, event.viaVPN ? 1 : 0)
            sqlite3_bind_int64(stmt, 28, event.bytesOut)
            sqlite3_bind_int64(stmt, 29, event.bytesIn)
            bindOptText(stmt, 30, event.tlsVersion)
            bindOptText(stmt, 31, event.tlsALPN)
            bindOptText(stmt, 32, event.ja4)
            bindOptText(stmt, 33, event.httpMethod)
            bindOptText(stmt, 34, event.httpPath)
            bindOptText(stmt, 35, event.httpUserAgent)
            bindOptText(stmt, 36, event.protocolHint)
            bindOptText(stmt, 37, event.protocolBanner)
            if sqlite3_step(stmt) == SQLITE_DONE, let db, sqlite3_changes(db) > 0 {
                inserted = true
            }
        }

        guard inserted else { return }

        let isDenied = !event.action.contains("allowed")
        let hourBucket = Int64(floor(ts / 3600.0)) * 3600

        // Upsert hourly rollup
        upsertTrafficHourlyLocked(
            hourBucket: hourBucket,
            processID: procID,
            targetDomain: targetForRollup,
            remotePort: Int32(event.remotePort),
            proto: event.networkProtocol,
            direction: event.direction,
            action: event.action,
            connectDelta: isDenied ? 0 : 1,
            denyDelta: isDenied ? 1 : 0,
            bytesOutDelta: event.bytesOut,
            bytesInDelta: event.bytesIn,
            ts: ts
        )

        // Upsert permanent seen_pairs baseline
        upsertSeenPairLocked(
            processStableKey: event.process.stableKey,
            targetDomain: targetForRollup,
            ts: ts,
            connectDelta: isDenied ? 0 : 1,
            denyDelta: isDenied ? 1 : 0,
            bytesOutDelta: event.bytesOut,
            bytesInDelta: event.bytesIn,
            port: event.remotePort,
            ja4: event.ja4
        )
    }

    private func applyFlowReportUpdateLocked(_ update: FlowReportUpdate) {
        let selectSQL = """
        SELECT f.id, f.ts, f.process_id, p.stable_key,
               COALESCE(f.registrable_domain, f.remote_ip),
               f.remote_port, f.protocol, f.direction, f.action,
               f.bytes_out, f.bytes_in
        FROM flows f
        JOIN processes p ON p.id = f.process_id
        WHERE f.flow_id = ?1
        ORDER BY f.ts DESC
        LIMIT 1;
        """
        guard let sel = prepareLocked(selectSQL) else { return }
        defer { sqlite3_finalize(sel) }
        bindText(sel, 1, update.flowID.uuidString)
        guard sqlite3_step(sel) == SQLITE_ROW else { return }

        let rowID = colText(sel, 0)
        let origTS = sqlite3_column_double(sel, 1)
        let procID = sqlite3_column_int64(sel, 2)
        let stableKey = colText(sel, 3)
        let targetDomain = colText(sel, 4)
        let remotePort = sqlite3_column_int(sel, 5)
        let proto = colText(sel, 6)
        let direction = colText(sel, 7)
        let action = colText(sel, 8)
        let prevOut = sqlite3_column_int64(sel, 9)
        let prevIn = sqlite3_column_int64(sel, 10)

        let newOut = max(prevOut, update.bytesOut)
        let newIn = max(prevIn, update.bytesIn)
        let deltaOut = max(0, newOut - prevOut)
        let deltaIn = max(0, newIn - prevIn)
        let newState = update.closed ? "closed" : "active"

        let updSQL = """
        UPDATE flows
        SET bytes_out = ?1,
            bytes_in = ?2,
            duration_ms = MAX(COALESCE(duration_ms, 0), ?3),
            state = ?4,
            closed_at = CASE WHEN ?5 = 1 THEN ?6 ELSE closed_at END
        WHERE id = ?7;
        """
        if let upd = prepareLocked(updSQL) {
            defer { sqlite3_finalize(upd) }
            sqlite3_bind_int64(upd, 1, newOut)
            sqlite3_bind_int64(upd, 2, newIn)
            sqlite3_bind_int64(upd, 3, max(0, update.durationMs))
            bindText(upd, 4, newState)
            sqlite3_bind_int(upd, 5, update.closed ? 1 : 0)
            sqlite3_bind_double(upd, 6, update.timestamp.timeIntervalSince1970)
            bindText(upd, 7, rowID)
            sqlite3_step(upd)
        }

        if deltaOut > 0 || deltaIn > 0 {
            let hourBucket = Int64(floor(origTS / 3600.0)) * 3600
            upsertTrafficHourlyLocked(
                hourBucket: hourBucket,
                processID: procID,
                targetDomain: targetDomain,
                remotePort: remotePort,
                proto: proto,
                direction: direction,
                action: action,
                connectDelta: 0,
                denyDelta: 0,
                bytesOutDelta: deltaOut,
                bytesInDelta: deltaIn,
                ts: update.timestamp.timeIntervalSince1970
            )
            upsertSeenPairLocked(
                processStableKey: stableKey,
                targetDomain: targetDomain,
                ts: update.timestamp.timeIntervalSince1970,
                connectDelta: 0,
                denyDelta: 0,
                bytesOutDelta: deltaOut,
                bytesInDelta: deltaIn,
                port: nil,
                ja4: nil
            )
        }
    }

    private func upsertTrafficHourlyLocked(
        hourBucket: Int64,
        processID: Int64,
        targetDomain: String,
        remotePort: Int32,
        proto: String,
        direction: String,
        action: String,
        connectDelta: Int64,
        denyDelta: Int64,
        bytesOutDelta: Int64,
        bytesInDelta: Int64,
        ts: Double
    ) {
        let sql = """
        INSERT INTO traffic_hourly (
            hour_bucket, process_id, registrable_domain, remote_port, protocol, direction, action,
            connect_count, deny_count, bytes_out, bytes_in, first_seen, last_seen
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?12)
        ON CONFLICT(hour_bucket, process_id, registrable_domain, remote_port, protocol, direction, action) DO UPDATE SET
            connect_count = traffic_hourly.connect_count + excluded.connect_count,
            deny_count = traffic_hourly.deny_count + excluded.deny_count,
            bytes_out = traffic_hourly.bytes_out + excluded.bytes_out,
            bytes_in = traffic_hourly.bytes_in + excluded.bytes_in,
            first_seen = MIN(traffic_hourly.first_seen, excluded.first_seen),
            last_seen = MAX(traffic_hourly.last_seen, excluded.last_seen);
        """
        guard let stmt = prepareLocked(sql) else { return }
        defer { sqlite3_finalize(stmt) }
        sqlite3_bind_int64(stmt, 1, hourBucket)
        sqlite3_bind_int64(stmt, 2, processID)
        bindText(stmt, 3, targetDomain)
        sqlite3_bind_int(stmt, 4, remotePort)
        bindText(stmt, 5, proto)
        bindText(stmt, 6, direction)
        bindText(stmt, 7, action)
        sqlite3_bind_int64(stmt, 8, connectDelta)
        sqlite3_bind_int64(stmt, 9, denyDelta)
        sqlite3_bind_int64(stmt, 10, bytesOutDelta)
        sqlite3_bind_int64(stmt, 11, bytesInDelta)
        sqlite3_bind_double(stmt, 12, ts)
        sqlite3_step(stmt)
    }

    private func upsertSeenPairLocked(
        processStableKey: String,
        targetDomain: String,
        ts: Double,
        connectDelta: Int64,
        denyDelta: Int64,
        bytesOutDelta: Int64,
        bytesInDelta: Int64,
        port: UInt16?,
        ja4: String?
    ) {
        let portStr = port.map { String($0) } ?? ""
        let ja4Str = ja4 ?? ""

        let selectSQL = "SELECT ports_seen, ja4_seen FROM seen_pairs WHERE process_stable_key = ?1 AND target_domain = ?2 LIMIT 1;"
        var mergedPorts = portStr
        var mergedJA4 = ja4Str
        if let sel = prepareLocked(selectSQL) {
            defer { sqlite3_finalize(sel) }
            bindText(sel, 1, processStableKey)
            bindText(sel, 2, targetDomain)
            if sqlite3_step(sel) == SQLITE_ROW {
                let existingPorts = colText(sel, 0)
                let existingJA4 = colText(sel, 1)
                mergedPorts = mergeBoundedCSV(existing: existingPorts, add: portStr, maxItems: 24)
                mergedJA4 = mergeBoundedCSV(existing: existingJA4, add: ja4Str, maxItems: 8)
            }
        }

        let sql = """
        INSERT INTO seen_pairs (
            process_stable_key, target_domain, first_seen, last_seen,
            total_connects, total_denies, total_bytes_out, total_bytes_in, ports_seen, ja4_seen
        ) VALUES (?1, ?2, ?3, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
        ON CONFLICT(process_stable_key, target_domain) DO UPDATE SET
            first_seen = MIN(seen_pairs.first_seen, excluded.first_seen),
            last_seen = MAX(seen_pairs.last_seen, excluded.last_seen),
            total_connects = seen_pairs.total_connects + excluded.total_connects,
            total_denies = seen_pairs.total_denies + excluded.total_denies,
            total_bytes_out = seen_pairs.total_bytes_out + excluded.total_bytes_out,
            total_bytes_in = seen_pairs.total_bytes_in + excluded.total_bytes_in,
            ports_seen = excluded.ports_seen,
            ja4_seen = excluded.ja4_seen;
        """
        guard let stmt = prepareLocked(sql) else { return }
        defer { sqlite3_finalize(stmt) }
        bindText(stmt, 1, processStableKey)
        bindText(stmt, 2, targetDomain)
        sqlite3_bind_double(stmt, 3, ts)
        sqlite3_bind_int64(stmt, 4, connectDelta)
        sqlite3_bind_int64(stmt, 5, denyDelta)
        sqlite3_bind_int64(stmt, 6, bytesOutDelta)
        sqlite3_bind_int64(stmt, 7, bytesInDelta)
        bindText(stmt, 8, mergedPorts)
        bindText(stmt, 9, mergedJA4)
        sqlite3_step(stmt)
    }

    private func mergeBoundedCSV(existing: String, add: String, maxItems: Int) -> String {
        guard !add.isEmpty else { return existing }
        var items = existing.isEmpty ? [] : existing.split(separator: ",").map(String.init)
        if !items.contains(add), items.count < maxItems {
            items.append(add)
        }
        return items.joined(separator: ",")
    }

    private func insertDNSLocked(_ entry: DNSLogEntry) {
        let ts = entry.timestamp.timeIntervalSince1970
        let procID: Int64? = entry.process.map { upsertProcessLocked($0, at: ts) }
        let regDomain = RuleEngine.registrableDomainName(for: entry.domain)
        let metrics: DNSDomainMetrics? = entry.subdomainEntropy == nil ? DNSDomainMetrics.analyze(entry.domain) : nil
        let entropy = entry.subdomainEntropy ?? metrics?.subdomainEntropy ?? 0
        let maxLabel = entry.maxLabelLength ?? metrics?.maxLabelLength ?? 0
        let labelCount = entry.labelCount ?? metrics?.labelCount ?? 0

        let ipsStr = entry.resolvedIPs.isEmpty ? nil : entry.resolvedIPs.joined(separator: ",")
        let cnamesStr = (entry.cnames?.isEmpty == false) ? entry.cnames?.joined(separator: ",") : nil

        let sql = """
        INSERT OR IGNORE INTO dns_queries (
            id, ts, process_id, pid, domain, registrable_domain, query_type, action,
            rcode, upstream, resolved_ips, cnames, min_ttl, latency_ms,
            query_bytes, response_bytes, subdomain_entropy, max_label_length, label_count
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19);
        """
        var inserted = false
        if let stmt = prepareLocked(sql) {
            defer { sqlite3_finalize(stmt) }
            bindText(stmt, 1, entry.id.uuidString)
            sqlite3_bind_double(stmt, 2, ts)
            if let pidVal = procID, pidVal > 0 {
                sqlite3_bind_int64(stmt, 3, pidVal)
            } else {
                sqlite3_bind_null(stmt, 3)
            }
            if let proc = entry.process {
                sqlite3_bind_int(stmt, 4, proc.pid)
            } else {
                sqlite3_bind_null(stmt, 4)
            }
            bindText(stmt, 5, entry.domain)
            bindText(stmt, 6, regDomain)
            bindText(stmt, 7, entry.queryType)
            bindText(stmt, 8, entry.action)
            bindOptText(stmt, 9, entry.rcode)
            bindOptText(stmt, 10, entry.upstream)
            bindOptText(stmt, 11, ipsStr)
            bindOptText(stmt, 12, cnamesStr)
            if let ttl = entry.minTTL {
                sqlite3_bind_int64(stmt, 13, Int64(ttl))
            } else {
                sqlite3_bind_null(stmt, 13)
            }
            sqlite3_bind_double(stmt, 14, entry.latencyMs)
            if let qb = entry.queryBytes { sqlite3_bind_int(stmt, 15, Int32(qb)) } else { sqlite3_bind_null(stmt, 15) }
            if let rb = entry.responseBytes { sqlite3_bind_int(stmt, 16, Int32(rb)) } else { sqlite3_bind_null(stmt, 16) }
            sqlite3_bind_double(stmt, 17, entropy)
            sqlite3_bind_int(stmt, 18, Int32(maxLabel))
            sqlite3_bind_int(stmt, 19, Int32(labelCount))
            if sqlite3_step(stmt) == SQLITE_DONE, let db, sqlite3_changes(db) > 0 {
                inserted = true
            }
        }

        guard inserted else { return }

        let hourBucket = Int64(floor(ts / 3600.0)) * 3600
        let blockedDelta: Int64 = entry.action == "blocked" ? 1 : 0
        let nxDelta: Int64 = (entry.rcode == "NXDOMAIN" && entry.action != "blocked") ? 1 : 0
        let rollupSQL = """
        INSERT INTO dns_hourly (hour_bucket, process_id, registrable_domain, query_count, blocked_count, nxdomain_count, max_entropy)
        VALUES (?1, ?2, ?3, 1, ?4, ?5, ?6)
        ON CONFLICT(hour_bucket, process_id, registrable_domain) DO UPDATE SET
            query_count = dns_hourly.query_count + 1,
            blocked_count = dns_hourly.blocked_count + excluded.blocked_count,
            nxdomain_count = dns_hourly.nxdomain_count + excluded.nxdomain_count,
            max_entropy = MAX(dns_hourly.max_entropy, excluded.max_entropy);
        """
        if let stmt = prepareLocked(rollupSQL) {
            defer { sqlite3_finalize(stmt) }
            sqlite3_bind_int64(stmt, 1, hourBucket)
            sqlite3_bind_int64(stmt, 2, procID ?? 0)
            bindText(stmt, 3, regDomain)
            sqlite3_bind_int64(stmt, 4, blockedDelta)
            sqlite3_bind_int64(stmt, 5, nxDelta)
            sqlite3_bind_double(stmt, 6, entropy)
            sqlite3_step(stmt)
        }
    }

    // MARK: - Forensic Queries

    public func queryConnections(_ filter: ConnectionQueryFilter) -> [ConnectionEvent] {
        queue.sync {
            guard db != nil else { return [] }
            var clauses: [String] = []
            var binds: [SQLBindValue] = []

            if let since = filter.since {
                clauses.append("f.ts >= ?")
                binds.append(.double(since.timeIntervalSince1970))
            }
            if let until = filter.until {
                clauses.append("f.ts <= ?")
                binds.append(.double(until.timeIntervalSince1970))
            }
            if let proc = filter.process?.trimmingCharacters(in: .whitespacesAndNewlines), !proc.isEmpty {
                let pat = "%\(proc.lowercased())%"
                clauses.append("(LOWER(p.name) LIKE ? OR LOWER(p.path) LIKE ? OR LOWER(COALESCE(p.signing_id, '')) LIKE ? OR LOWER(COALESCE(f.command_line, '')) LIKE ?)")
                binds.append(contentsOf: [.text(pat), .text(pat), .text(pat), .text(pat)])
            }
            if let sig = filter.signingID?.trimmingCharacters(in: .whitespacesAndNewlines), !sig.isEmpty {
                clauses.append("LOWER(COALESCE(p.signing_id, '')) LIKE ?")
                binds.append(.text("%\(sig.lowercased())%"))
            }
            if let team = filter.teamID?.trimmingCharacters(in: .whitespacesAndNewlines), !team.isEmpty {
                clauses.append("LOWER(COALESCE(p.team_id, '')) = ?")
                binds.append(.text(team.lowercased()))
            }
            if let host = filter.host?.trimmingCharacters(in: .whitespacesAndNewlines), !host.isEmpty {
                let pat = "%\(host.lowercased())%"
                clauses.append("(LOWER(COALESCE(f.remote_hostname, '')) LIKE ? OR LOWER(f.remote_ip) LIKE ?)")
                binds.append(contentsOf: [.text(pat), .text(pat)])
            }
            if let domain = filter.domain?.trimmingCharacters(in: .whitespacesAndNewlines), !domain.isEmpty {
                let norm = RuleEngine.normalizeDomain(domain)
                clauses.append("(LOWER(COALESCE(f.registrable_domain, '')) = ? OR LOWER(COALESCE(f.remote_hostname, '')) LIKE ?)")
                binds.append(contentsOf: [.text(norm), .text("%\(norm)%")])
            }
            if let ip = filter.ip?.trimmingCharacters(in: .whitespacesAndNewlines), !ip.isEmpty {
                clauses.append("f.remote_ip = ?")
                binds.append(.text(ip))
            }
            if let port = filter.port {
                clauses.append("f.remote_port = ?")
                binds.append(.int64(Int64(port)))
            }
            if let proto = filter.networkProtocol?.lowercased(), !proto.isEmpty, proto != "any" {
                clauses.append("LOWER(f.protocol) = ?")
                binds.append(.text(proto))
            }
            if let dir = filter.direction?.lowercased(), !dir.isEmpty {
                clauses.append("LOWER(f.direction) = ?")
                binds.append(.text(dir))
            }
            if let act = filter.action?.lowercased(), !act.isEmpty {
                clauses.append("LOWER(f.action) = ?")
                binds.append(.text(act))
            }
            if let reason = filter.reason?.lowercased(), !reason.isEmpty {
                clauses.append("LOWER(COALESCE(f.reason, '')) LIKE ?")
                binds.append(.text("%\(reason)%"))
            }
            if let ja4 = filter.ja4?.lowercased(), !ja4.isEmpty {
                clauses.append("LOWER(COALESCE(f.ja4, '')) LIKE ?")
                binds.append(.text("%\(ja4)%"))
            }
            if let minOut = filter.minBytesOut {
                clauses.append("f.bytes_out >= ?")
                binds.append(.int64(minOut))
            }
            if let minIn = filter.minBytesIn {
                clauses.append("f.bytes_in >= ?")
                binds.append(.int64(minIn))
            }
            if filter.rawIPOnly {
                clauses.append("(f.remote_hostname IS NULL OR f.dns_correlated = 'no_dns_raw_ip')")
            }
            if filter.suspiciousOnly {
                clauses.append("""
                (p.is_ad_hoc_signed = 1
                 OR p.signing_id IS NULL
                 OR f.action != 'allowed'
                 OR LOWER(COALESCE(f.reason, '')) LIKE '%suspicious%'
                 OR LOWER(COALESCE(f.reason, '')) LIKE '%unsigned%'
                 OR LOWER(COALESCE(f.reason, '')) LIKE '%raw_ip%'
                 OR LOWER(COALESCE(f.reason, '')) LIKE '%script%'
                 OR LOWER(p.path) LIKE '/tmp/%'
                 OR LOWER(p.path) LIKE '%/downloads/%')
                """)
            }

            let whereClause = clauses.isEmpty ? "" : "WHERE " + clauses.joined(separator: " AND ")
            let orderClause: String
            switch filter.sortBy.lowercased() {
            case "bytes_out": orderClause = "ORDER BY f.bytes_out DESC, f.ts DESC"
            case "bytes_in": orderClause = "ORDER BY f.bytes_in DESC, f.ts DESC"
            case "duration": orderClause = "ORDER BY COALESCE(f.duration_ms, 0) DESC, f.ts DESC"
            default: orderClause = "ORDER BY f.ts DESC"
            }

            let sql = """
            SELECT f.id, f.flow_id, f.ts, f.closed_at, f.duration_ms,
                   f.pid, p.path, p.name, p.bundle_id, p.signing_id, p.team_id,
                   p.is_platform_binary, p.is_ad_hoc_signed, p.uid,
                   f.parent_name, f.parent_path, f.responsible_path, f.ancestry, f.command_line, f.binary_sha256,
                   f.direction, f.local_port, f.remote_ip, f.remote_hostname, f.hostname_source, f.dns_correlated,
                   f.remote_port, f.protocol, f.action, f.matched_rule_id, f.reason,
                   f.state, f.via_vpn, f.bytes_out, f.bytes_in,
                   f.tls_version, f.tls_alpn, f.ja4, f.http_method, f.http_path, f.http_user_agent,
                   f.protocol_hint, f.protocol_banner
            FROM flows f
            JOIN processes p ON p.id = f.process_id
            \(whereClause)
            \(orderClause)
            LIMIT ? OFFSET ?;
            """
            binds.append(.int64(Int64(filter.limit)))
            binds.append(.int64(Int64(filter.offset)))

            guard let stmt = prepareLocked(sql) else { return [] }
            defer { sqlite3_finalize(stmt) }
            bindAll(stmt, binds)

            var results: [ConnectionEvent] = []
            while sqlite3_step(stmt) == SQLITE_ROW {
                results.append(decodeConnectionRow(stmt))
            }
            return results
        }
    }

    public func queryDNS(_ filter: DNSQueryFilter) -> [DNSLogEntry] {
        queue.sync {
            guard db != nil else { return [] }
            var clauses: [String] = []
            var binds: [SQLBindValue] = []

            if let since = filter.since {
                clauses.append("d.ts >= ?")
                binds.append(.double(since.timeIntervalSince1970))
            }
            if let until = filter.until {
                clauses.append("d.ts <= ?")
                binds.append(.double(until.timeIntervalSince1970))
            }
            if let domain = filter.domain?.trimmingCharacters(in: .whitespacesAndNewlines), !domain.isEmpty {
                clauses.append("LOWER(d.domain) LIKE ?")
                binds.append(.text("%\(domain.lowercased())%"))
            }
            if let proc = filter.process?.trimmingCharacters(in: .whitespacesAndNewlines), !proc.isEmpty {
                let pat = "%\(proc.lowercased())%"
                clauses.append("(LOWER(COALESCE(p.name, '')) LIKE ? OR LOWER(COALESCE(p.path, '')) LIKE ? OR LOWER(COALESCE(p.signing_id, '')) LIKE ?)")
                binds.append(contentsOf: [.text(pat), .text(pat), .text(pat)])
            }
            if let qtype = filter.qtype?.uppercased(), !qtype.isEmpty {
                clauses.append("UPPER(d.query_type) = ?")
                binds.append(.text(qtype))
            }
            if let rcode = filter.rcode?.uppercased(), !rcode.isEmpty {
                clauses.append("UPPER(COALESCE(d.rcode, '')) = ?")
                binds.append(.text(rcode))
            }
            if let action = filter.action?.lowercased(), !action.isEmpty {
                clauses.append("LOWER(d.action) = ?")
                binds.append(.text(action))
            }
            if let minEnt = filter.minEntropy {
                clauses.append("COALESCE(d.subdomain_entropy, 0) >= ?")
                binds.append(.double(minEnt))
            }
            if let minLen = filter.minLabelLength {
                clauses.append("COALESCE(d.max_label_length, 0) >= ?")
                binds.append(.int64(Int64(minLen)))
            }
            if filter.nxdomainOnly {
                clauses.append("UPPER(COALESCE(d.rcode, '')) = 'NXDOMAIN' AND d.action != 'blocked'")
            }

            let whereClause = clauses.isEmpty ? "" : "WHERE " + clauses.joined(separator: " AND ")
            let sql = """
            SELECT d.id, d.ts, d.domain, d.query_type, d.action, d.rcode, d.upstream,
                   d.resolved_ips, d.cnames, d.min_ttl, d.latency_ms,
                   d.query_bytes, d.response_bytes, d.subdomain_entropy, d.max_label_length, d.label_count,
                   d.pid, p.path, p.name, p.bundle_id, p.signing_id, p.team_id,
                   p.is_platform_binary, p.is_ad_hoc_signed, p.uid
            FROM dns_queries d
            LEFT JOIN processes p ON p.id = d.process_id
            \(whereClause)
            ORDER BY d.ts DESC
            LIMIT ? OFFSET ?;
            """
            binds.append(.int64(Int64(filter.limit)))
            binds.append(.int64(Int64(filter.offset)))

            guard let stmt = prepareLocked(sql) else { return [] }
            defer { sqlite3_finalize(stmt) }
            bindAll(stmt, binds)

            var results: [DNSLogEntry] = []
            while sqlite3_step(stmt) == SQLITE_ROW {
                results.append(decodeDNSRow(stmt))
            }
            return results
        }
    }

    // MARK: - Aggregated Traffic Summary (Hot Flows or 1-Year Hourly Rollups)

    public func trafficSummary(_ query: TrafficSummaryQuery) -> [[String: Any]] {
        queue.sync {
            guard db != nil else { return [] }
            let sinceTS = query.since.timeIntervalSince1970
            let untilTS = query.until.timeIntervalSince1970
            let rawCutoff = Date().addingTimeInterval(-Double(rawRetentionDays) * 86_400).timeIntervalSince1970
            let useHourly = (query.groupBy != "ip") && (sinceTS < rawCutoff || (untilTS - sinceTS) > 7 * 86_400)

            var clauses: [String] = []
            var binds: [SQLBindValue] = []

            if useHourly {
                let startBucket = Int64(floor(sinceTS / 3600.0)) * 3600
                let endBucket = Int64(ceil(untilTS / 3600.0)) * 3600
                clauses.append("h.hour_bucket >= ? AND h.hour_bucket <= ?")
                binds.append(contentsOf: [.int64(startBucket), .int64(endBucket)])
                if let proc = query.process?.lowercased(), !proc.isEmpty {
                    let pat = "%\(proc)%"
                    clauses.append("(LOWER(p.name) LIKE ? OR LOWER(p.path) LIKE ? OR LOWER(COALESCE(p.signing_id, '')) LIKE ?)")
                    binds.append(contentsOf: [.text(pat), .text(pat), .text(pat)])
                }
                if let dom = query.domain?.lowercased(), !dom.isEmpty {
                    let reg = RuleEngine.registrableDomainName(for: dom)
                    clauses.append("(LOWER(h.registrable_domain) LIKE ? OR LOWER(h.registrable_domain) = ?)")
                    binds.append(contentsOf: [.text("%\(dom)%"), .text(reg)])
                }
                if let act = query.action?.lowercased(), !act.isEmpty {
                    clauses.append("LOWER(h.action) = ?")
                    binds.append(.text(act))
                }
                if let dir = query.direction?.lowercased(), !dir.isEmpty {
                    clauses.append("LOWER(h.direction) = ?")
                    binds.append(.text(dir))
                }
            } else {
                clauses.append("f.ts >= ? AND f.ts <= ?")
                binds.append(contentsOf: [.double(sinceTS), .double(untilTS)])
                if let proc = query.process?.lowercased(), !proc.isEmpty {
                    let pat = "%\(proc)%"
                    clauses.append("(LOWER(p.name) LIKE ? OR LOWER(p.path) LIKE ? OR LOWER(COALESCE(p.signing_id, '')) LIKE ?)")
                    binds.append(contentsOf: [.text(pat), .text(pat), .text(pat)])
                }
                if let dom = query.domain?.lowercased(), !dom.isEmpty {
                    let pat = "%\(dom)%"
                    clauses.append("(LOWER(COALESCE(f.registrable_domain, '')) LIKE ? OR LOWER(COALESCE(f.remote_hostname, '')) LIKE ? OR LOWER(f.remote_ip) LIKE ?)")
                    binds.append(contentsOf: [.text(pat), .text(pat), .text(pat)])
                }
                if let act = query.action?.lowercased(), !act.isEmpty {
                    clauses.append("LOWER(f.action) = ?")
                    binds.append(.text(act))
                }
                if let dir = query.direction?.lowercased(), !dir.isEmpty {
                    clauses.append("LOWER(f.direction) = ?")
                    binds.append(.text(dir))
                }
            }

            let whereClause = "WHERE " + clauses.joined(separator: " AND ")
            let orderExpr: String
            switch query.sortBy.lowercased() {
            case "bytes_out": orderExpr = "bytes_out DESC"
            case "bytes_in": orderExpr = "bytes_in DESC"
            case "connects": orderExpr = "connects DESC"
            case "denies": orderExpr = "denies DESC"
            case "last_seen": orderExpr = "last_seen DESC"
            default: orderExpr = "(bytes_out + bytes_in) DESC, connects DESC"
            }

            let sql: String
            if useHourly {
                let groupKeyExpr: String
                let extraSelect: String
                switch query.groupBy.lowercased() {
                case "domain":
                    groupKeyExpr = "h.registrable_domain"
                    extraSelect = "COUNT(DISTINCT h.process_id) AS unique_peers"
                case "port":
                    groupKeyExpr = "CAST(h.remote_port AS TEXT) || '/' || h.protocol"
                    extraSelect = "COUNT(DISTINCT h.process_id) AS unique_peers"
                case "hour":
                    groupKeyExpr = "CAST(h.hour_bucket AS TEXT)"
                    extraSelect = "COUNT(DISTINCT h.registrable_domain) AS unique_peers"
                case "day":
                    groupKeyExpr = "CAST((h.hour_bucket / 86400) * 86400 AS TEXT)"
                    extraSelect = "COUNT(DISTINCT h.registrable_domain) AS unique_peers"
                default: // process
                    groupKeyExpr = "p.stable_key"
                    extraSelect = "COUNT(DISTINCT h.registrable_domain) AS unique_peers"
                }

                sql = """
                SELECT \(groupKeyExpr) AS grp,
                       MAX(p.name) AS proc_name,
                       MAX(p.path) AS proc_path,
                       MAX(p.signing_id) AS signing_id,
                       SUM(h.connect_count) AS connects,
                       SUM(h.deny_count) AS denies,
                       SUM(h.bytes_out) AS bytes_out,
                       SUM(h.bytes_in) AS bytes_in,
                       MIN(h.first_seen) AS first_seen,
                       MAX(h.last_seen) AS last_seen,
                       \(extraSelect)
                FROM traffic_hourly h
                JOIN processes p ON p.id = h.process_id
                \(whereClause)
                GROUP BY grp
                ORDER BY \(orderExpr)
                LIMIT ?;
                """
            } else {
                let groupKeyExpr: String
                let extraSelect: String
                switch query.groupBy.lowercased() {
                case "domain":
                    groupKeyExpr = "COALESCE(f.registrable_domain, f.remote_ip)"
                    extraSelect = "COUNT(DISTINCT f.process_id) AS unique_peers"
                case "ip":
                    groupKeyExpr = "f.remote_ip"
                    extraSelect = "COUNT(DISTINCT f.process_id) AS unique_peers"
                case "port":
                    groupKeyExpr = "CAST(f.remote_port AS TEXT) || '/' || f.protocol"
                    extraSelect = "COUNT(DISTINCT f.process_id) AS unique_peers"
                case "hour":
                    groupKeyExpr = "CAST((CAST(f.ts AS INTEGER) / 3600) * 3600 AS TEXT)"
                    extraSelect = "COUNT(DISTINCT COALESCE(f.registrable_domain, f.remote_ip)) AS unique_peers"
                case "day":
                    groupKeyExpr = "CAST((CAST(f.ts AS INTEGER) / 86400) * 86400 AS TEXT)"
                    extraSelect = "COUNT(DISTINCT COALESCE(f.registrable_domain, f.remote_ip)) AS unique_peers"
                default: // process
                    groupKeyExpr = "p.stable_key"
                    extraSelect = "COUNT(DISTINCT COALESCE(f.registrable_domain, f.remote_ip)) AS unique_peers"
                }

                sql = """
                SELECT \(groupKeyExpr) AS grp,
                       MAX(p.name) AS proc_name,
                       MAX(p.path) AS proc_path,
                       MAX(p.signing_id) AS signing_id,
                       SUM(CASE WHEN f.action LIKE '%allowed%' THEN 1 ELSE 0 END) AS connects,
                       SUM(CASE WHEN f.action NOT LIKE '%allowed%' THEN 1 ELSE 0 END) AS denies,
                       SUM(f.bytes_out) AS bytes_out,
                       SUM(f.bytes_in) AS bytes_in,
                       MIN(f.ts) AS first_seen,
                       MAX(f.ts) AS last_seen,
                       \(extraSelect)
                FROM flows f
                JOIN processes p ON p.id = f.process_id
                \(whereClause)
                GROUP BY grp
                ORDER BY \(orderExpr)
                LIMIT ?;
                """
            }

            binds.append(.int64(Int64(query.limit)))
            guard let stmt = prepareLocked(sql) else { return [] }
            defer { sqlite3_finalize(stmt) }
            bindAll(stmt, binds)

            let iso = ISO8601DateFormatter()
            var rows: [[String: Any]] = []
            while sqlite3_step(stmt) == SQLITE_ROW {
                let key = colText(stmt, 0)
                let connects = sqlite3_column_int64(stmt, 4)
                let denies = sqlite3_column_int64(stmt, 5)
                let bytesOut = sqlite3_column_int64(stmt, 6)
                let bytesIn = sqlite3_column_int64(stmt, 7)
                let firstSeen = sqlite3_column_double(stmt, 8)
                let lastSeen = sqlite3_column_double(stmt, 9)
                let uniquePeers = sqlite3_column_int64(stmt, 10)

                var item: [String: Any] = [
                    "key": key,
                    "connects": connects,
                    "denies": denies,
                    "bytes_out": bytesOut,
                    "bytes_in": bytesIn,
                    "total_bytes": bytesOut + bytesIn,
                    "unique_peers": uniquePeers,
                    "first_seen": iso.string(from: Date(timeIntervalSince1970: firstSeen)),
                    "last_seen": iso.string(from: Date(timeIntervalSince1970: lastSeen))
                ]
                if query.groupBy.lowercased() == "process" {
                    item["process_name"] = colText(stmt, 1)
                    item["process_path"] = colText(stmt, 2)
                    if let sig = colOptText(stmt, 3) { item["signing_id"] = sig }
                } else if query.groupBy.lowercased() == "hour" || query.groupBy.lowercased() == "day",
                          let epoch = Double(key) {
                    item["bucket_iso"] = iso.string(from: Date(timeIntervalSince1970: epoch))
                }
                rows.append(item)
            }
            return rows
        }
    }

    // MARK: - Multi-Vector Threat & Anomaly Detection Engine

    public func detectAnomalies(_ query: AnomalyQuery) -> [String: Any] {
        queue.sync {
            guard db != nil else { return ["error": "telemetry database unavailable"] }
            let active = query.categories ?? AnomalyQuery.allCategories
            let sinceTS = query.since.timeIntervalSince1970
            let untilTS = query.until.timeIntervalSince1970
            let iso = ISO8601DateFormatter()

            var findings: [String: Any] = [:]
            var totalFindings = 0

            if active.contains("first_seen") {
                let items = detectFirstSeenLocked(sinceTS: sinceTS, untilTS: untilTS, limit: query.limitPerCategory, iso: iso)
                findings["first_seen"] = items
                totalFindings += items.count
            }
            if active.contains("exfiltration") {
                let items = detectExfiltrationLocked(sinceTS: sinceTS, untilTS: untilTS, minBytes: query.minExfilBytes, limit: query.limitPerCategory, iso: iso)
                findings["exfiltration"] = items
                totalFindings += items.count
            }
            if active.contains("beaconing") {
                let items = detectBeaconingLocked(sinceTS: sinceTS, untilTS: untilTS, minHits: query.minBeaconHits, limit: query.limitPerCategory, iso: iso)
                findings["beaconing"] = items
                totalFindings += items.count
            }
            if active.contains("dns_tunneling") {
                let items = detectDNSTunnelingLocked(sinceTS: sinceTS, untilTS: untilTS, limit: query.limitPerCategory, iso: iso)
                findings["dns_tunneling"] = items
                totalFindings += items.count
            }
            if active.contains("dns_bypass") {
                let items = detectDNSBypassLocked(sinceTS: sinceTS, untilTS: untilTS, limit: query.limitPerCategory, iso: iso)
                findings["dns_bypass"] = items
                totalFindings += items.count
            }
            if active.contains("binary_drift") {
                let items = detectBinaryDriftLocked(sinceTS: sinceTS, untilTS: untilTS, limit: query.limitPerCategory, iso: iso)
                findings["binary_drift"] = items
                totalFindings += items.count
            }
            if active.contains("suspicious_procs") {
                let items = detectSuspiciousProcsLocked(sinceTS: sinceTS, untilTS: untilTS, limit: query.limitPerCategory, iso: iso)
                findings["suspicious_procs"] = items
                totalFindings += items.count
            }
            if active.contains("port_scan") {
                let items = detectPortScanLocked(sinceTS: sinceTS, untilTS: untilTS, limit: query.limitPerCategory)
                findings["port_scan"] = items
                totalFindings += items.count
            }
            if active.contains("deny_bursts") {
                let items = detectDenyBurstsLocked(sinceTS: sinceTS, untilTS: untilTS, limit: query.limitPerCategory, iso: iso)
                findings["deny_bursts"] = items
                totalFindings += items.count
            }
            if active.contains("inbound") {
                let items = detectInboundLocked(sinceTS: sinceTS, untilTS: untilTS, limit: query.limitPerCategory, iso: iso)
                findings["inbound"] = items
                totalFindings += items.count
            }

            return [
                "window_since": iso.string(from: query.since),
                "window_until": iso.string(from: query.until),
                "total_findings": totalFindings,
                "findings": findings
            ]
        }
    }

    private func detectFirstSeenLocked(sinceTS: Double, untilTS: Double, limit: Int, iso: ISO8601DateFormatter) -> [[String: Any]] {
        let sql = """
        SELECT s.process_stable_key, COALESCE(p.name, s.process_stable_key), COALESCE(p.path, ''),
               p.signing_id, p.is_ad_hoc_signed, s.target_domain, s.first_seen, s.last_seen,
               s.total_connects, s.total_denies, s.total_bytes_out, s.total_bytes_in, s.ports_seen
        FROM seen_pairs s
        LEFT JOIN processes p ON p.stable_key = s.process_stable_key
        WHERE s.first_seen >= ?1 AND s.first_seen <= ?2
        ORDER BY s.total_bytes_out DESC, s.total_connects DESC
        LIMIT ?3;
        """
        guard let stmt = prepareLocked(sql) else { return [] }
        defer { sqlite3_finalize(stmt) }
        sqlite3_bind_double(stmt, 1, sinceTS)
        sqlite3_bind_double(stmt, 2, untilTS)
        sqlite3_bind_int(stmt, 3, Int32(limit))
        var out: [[String: Any]] = []
        while sqlite3_step(stmt) == SQLITE_ROW {
            let target = colText(stmt, 5)
            if RuleEngine.isPrivateOrLocalIP(target) { continue }
            var row: [String: Any] = [
                "process_key": colText(stmt, 0),
                "process_name": colText(stmt, 1),
                "process_path": colText(stmt, 2),
                "is_ad_hoc": sqlite3_column_int(stmt, 4) != 0,
                "target_domain": target,
                "first_seen": iso.string(from: Date(timeIntervalSince1970: sqlite3_column_double(stmt, 6))),
                "last_seen": iso.string(from: Date(timeIntervalSince1970: sqlite3_column_double(stmt, 7))),
                "connects": sqlite3_column_int64(stmt, 8),
                "denies": sqlite3_column_int64(stmt, 9),
                "bytes_out": sqlite3_column_int64(stmt, 10),
                "bytes_in": sqlite3_column_int64(stmt, 11),
                "ports_seen": colText(stmt, 12)
            ]
            if let sig = colOptText(stmt, 3) { row["signing_id"] = sig }
            out.append(row)
        }
        return out
    }

    private func detectExfiltrationLocked(sinceTS: Double, untilTS: Double, minBytes: Int64, limit: Int, iso: ISO8601DateFormatter) -> [[String: Any]] {
        let sql = """
        SELECT p.stable_key, p.name, p.path, p.signing_id,
               COALESCE(f.registrable_domain, f.remote_ip) AS target,
               COUNT(*) AS flows,
               SUM(f.bytes_out) AS out_bytes,
               SUM(f.bytes_in) AS in_bytes,
               MAX(f.ts) AS last_ts
        FROM flows f
        JOIN processes p ON p.id = f.process_id
        WHERE f.ts >= ?1 AND f.ts <= ?2 AND f.direction = 'outbound'
        GROUP BY p.stable_key, target
        HAVING out_bytes >= ?3
            OR (out_bytes >= 524288 AND CAST(out_bytes AS REAL) / MAX(in_bytes, 1) >= 3.0)
        ORDER BY out_bytes DESC
        LIMIT ?4;
        """
        guard let stmt = prepareLocked(sql) else { return [] }
        defer { sqlite3_finalize(stmt) }
        sqlite3_bind_double(stmt, 1, sinceTS)
        sqlite3_bind_double(stmt, 2, untilTS)
        sqlite3_bind_int64(stmt, 3, minBytes)
        sqlite3_bind_int(stmt, 4, Int32(limit))
        var out: [[String: Any]] = []
        while sqlite3_step(stmt) == SQLITE_ROW {
            let target = colText(stmt, 4)
            if RuleEngine.isPrivateOrLocalIP(target) { continue }
            let outB = sqlite3_column_int64(stmt, 6)
            let inB = sqlite3_column_int64(stmt, 7)
            let ratio = Double(outB) / Double(max(inB, 1))
            var row: [String: Any] = [
                "process_key": colText(stmt, 0),
                "process_name": colText(stmt, 1),
                "process_path": colText(stmt, 2),
                "target": target,
                "flows": sqlite3_column_int64(stmt, 5),
                "bytes_out": outB,
                "bytes_in": inB,
                "upload_download_ratio": (ratio * 100).rounded() / 100,
                "last_seen": iso.string(from: Date(timeIntervalSince1970: sqlite3_column_double(stmt, 8)))
            ]
            if let sig = colOptText(stmt, 3) { row["signing_id"] = sig }
            out.append(row)
        }
        return out
    }

    private func detectBeaconingLocked(sinceTS: Double, untilTS: Double, minHits: Int, limit: Int, iso: ISO8601DateFormatter) -> [[String: Any]] {
        // Fetch candidate (process, target) groups with >= minHits outbound connections
        let candSQL = """
        SELECT f.process_id, p.name, p.path, p.signing_id,
               COALESCE(f.remote_hostname, f.remote_ip) AS target,
               f.remote_port,
               COUNT(*) AS hits
        FROM flows f
        JOIN processes p ON p.id = f.process_id
        WHERE f.ts >= ?1 AND f.ts <= ?2 AND f.direction = 'outbound'
        GROUP BY f.process_id, target, f.remote_port
        HAVING hits >= ?3
        ORDER BY hits DESC
        LIMIT 200;
        """
        guard let stmt = prepareLocked(candSQL) else { return [] }
        defer { sqlite3_finalize(stmt) }
        sqlite3_bind_double(stmt, 1, sinceTS)
        sqlite3_bind_double(stmt, 2, untilTS)
        sqlite3_bind_int(stmt, 3, Int32(minHits))

        struct Candidate {
            let procID: Int64
            let procName: String
            let procPath: String
            let signingID: String?
            let target: String
            let port: Int32
            let hits: Int64
        }
        var candidates: [Candidate] = []
        while sqlite3_step(stmt) == SQLITE_ROW {
            let target = colText(stmt, 4)
            if RuleEngine.isPrivateOrLocalIP(target) { continue }
            candidates.append(Candidate(
                procID: sqlite3_column_int64(stmt, 0),
                procName: colText(stmt, 1),
                procPath: colText(stmt, 2),
                signingID: colOptText(stmt, 3),
                target: target,
                port: sqlite3_column_int(stmt, 5),
                hits: sqlite3_column_int64(stmt, 6)
            ))
        }

        let tsSQL = """
        SELECT ts, bytes_out FROM flows
        WHERE process_id = ?1 AND COALESCE(remote_hostname, remote_ip) = ?2 AND remote_port = ?3
          AND ts >= ?4 AND ts <= ?5 AND direction = 'outbound'
        ORDER BY ts ASC
        LIMIT 500;
        """
        var beacons: [[String: Any]] = []
        for cand in candidates {
            guard let tStmt = prepareLocked(tsSQL) else { continue }
            defer { sqlite3_finalize(tStmt) }
            sqlite3_bind_int64(tStmt, 1, cand.procID)
            bindText(tStmt, 2, cand.target)
            sqlite3_bind_int(tStmt, 3, cand.port)
            sqlite3_bind_double(tStmt, 4, sinceTS)
            sqlite3_bind_double(tStmt, 5, untilTS)

            var timestamps: [Double] = []
            var totalBytesOut: Int64 = 0
            while sqlite3_step(tStmt) == SQLITE_ROW {
                timestamps.append(sqlite3_column_double(tStmt, 0))
                totalBytesOut += sqlite3_column_int64(tStmt, 1)
            }
            guard timestamps.count >= minHits else { continue }
            let span = timestamps.last! - timestamps.first!
            guard span >= 60.0 else { continue }

            // Compute inter-arrival intervals, filtering bursts (< 1s) that represent parallel connections
            var intervals: [Double] = []
            for i in 1..<timestamps.count {
                let dt = timestamps[i] - timestamps[i - 1]
                if dt >= 1.0 { intervals.append(dt) }
            }
            guard intervals.count >= max(4, minHits - 1) else { continue }
            let mean = intervals.reduce(0, +) / Double(intervals.count)
            guard mean >= 5.0 else { continue }
            let variance = intervals.reduce(0) { $0 + ($1 - mean) * ($1 - mean) } / Double(intervals.count)
            let stddev = sqrt(variance)
            let cv = stddev / mean
            // Low coefficient of variation indicates periodic C2/heartbeat beaconing
            if cv <= 0.25 {
                var item: [String: Any] = [
                    "process_name": cand.procName,
                    "process_path": cand.procPath,
                    "target": cand.target,
                    "port": cand.port,
                    "hits": timestamps.count,
                    "interval_mean_sec": (mean * 10).rounded() / 10,
                    "interval_stddev_sec": (stddev * 10).rounded() / 10,
                    "jitter_cv": (cv * 1000).rounded() / 1000,
                    "span_sec": Int64(span),
                    "total_bytes_out": totalBytesOut,
                    "first_seen": iso.string(from: Date(timeIntervalSince1970: timestamps.first!)),
                    "last_seen": iso.string(from: Date(timeIntervalSince1970: timestamps.last!))
                ]
                if let sig = cand.signingID { item["signing_id"] = sig }
                beacons.append(item)
            }
        }

        beacons.sort { (($0["jitter_cv"] as? Double) ?? 1.0) < (($1["jitter_cv"] as? Double) ?? 1.0) }
        return Array(beacons.prefix(limit))
    }

    private func detectDNSTunnelingLocked(sinceTS: Double, untilTS: Double, limit: Int, iso: ISO8601DateFormatter) -> [[String: Any]] {
        var out: [[String: Any]] = []

        // 1. High-entropy / long-label subdomains (DNS tunneling or DGA).
        // Exclude local service-discovery/reverse-DNS namespaces (.local, .arpa, _dns-sd, _tcp/_udp, .ts.net).
        let entSQL = """
        SELECT d.registrable_domain,
               COALESCE(p.name, 'unknown') AS proc_name,
               COUNT(*) AS queries,
               COUNT(DISTINCT d.domain) AS unique_subdomains,
               MAX(d.subdomain_entropy) AS max_entropy,
               MAX(d.max_label_length) AS max_label,
               SUM(CASE WHEN d.query_type IN ('TXT', 'NULL', 'CNAME') THEN 1 ELSE 0 END) AS tunnel_qtypes,
               MAX(d.domain) AS sample_domain,
               MAX(d.ts) AS last_ts
        FROM dns_queries d
        LEFT JOIN processes p ON p.id = d.process_id
        WHERE d.ts >= ?1 AND d.ts <= ?2
          AND (COALESCE(d.subdomain_entropy, 0) >= 3.6 OR COALESCE(d.max_label_length, 0) >= 32)
          AND LOWER(d.domain) NOT LIKE '%.local'
          AND LOWER(d.domain) NOT LIKE '%.arpa'
          AND LOWER(d.domain) NOT LIKE '%.lan'
          AND LOWER(d.domain) NOT LIKE '%.internal'
          AND LOWER(d.domain) NOT LIKE '%.ts.net'
          AND LOWER(d.domain) NOT LIKE '%._dns-sd.%'
          AND LOWER(d.domain) NOT LIKE '%._tcp.%'
          AND LOWER(d.domain) NOT LIKE '%._udp.%'
        GROUP BY d.registrable_domain, proc_name
        ORDER BY max_entropy DESC, unique_subdomains DESC
        LIMIT ?3;
        """
        if let stmt = prepareLocked(entSQL) {
            defer { sqlite3_finalize(stmt) }
            sqlite3_bind_double(stmt, 1, sinceTS)
            sqlite3_bind_double(stmt, 2, untilTS)
            sqlite3_bind_int(stmt, 3, Int32(limit))
            while sqlite3_step(stmt) == SQLITE_ROW {
                out.append([
                    "signal": "high_entropy_or_long_label",
                    "registrable_domain": colText(stmt, 0),
                    "process_name": colText(stmt, 1),
                    "queries": sqlite3_column_int64(stmt, 2),
                    "unique_subdomains": sqlite3_column_int64(stmt, 3),
                    "max_entropy": (sqlite3_column_double(stmt, 4) * 1000).rounded() / 1000,
                    "max_label_length": sqlite3_column_int(stmt, 5),
                    "tunnel_qtype_queries": sqlite3_column_int64(stmt, 6),
                    "sample_domain": colText(stmt, 7),
                    "last_seen": iso.string(from: Date(timeIntervalSince1970: sqlite3_column_double(stmt, 8)))
                ])
            }
        }

        // 2. NXDOMAIN spikes per process (DGA / malware probing dead C2 domains).
        // Exclude local/service-discovery queries (.local, .arpa, _dns-sd, .ts.net).
        let nxSQL = """
        SELECT COALESCE(p.name, 'unknown') AS proc_name,
               COALESCE(p.path, '') AS proc_path,
               COUNT(*) AS nx_count,
               COUNT(DISTINCT d.domain) AS unique_nx_domains,
               MAX(d.ts) AS last_ts
        FROM dns_queries d
        LEFT JOIN processes p ON p.id = d.process_id
        WHERE d.ts >= ?1 AND d.ts <= ?2
          AND UPPER(COALESCE(d.rcode, '')) = 'NXDOMAIN'
          AND d.action != 'blocked'
          AND LOWER(d.domain) NOT LIKE '%.local'
          AND LOWER(d.domain) NOT LIKE '%.arpa'
          AND LOWER(d.domain) NOT LIKE '%.ts.net'
          AND LOWER(d.domain) NOT LIKE '%._dns-sd.%'
        GROUP BY proc_name, proc_path
        HAVING unique_nx_domains >= 10
        ORDER BY unique_nx_domains DESC
        LIMIT ?3;
        """
        if let stmt = prepareLocked(nxSQL) {
            defer { sqlite3_finalize(stmt) }
            sqlite3_bind_double(stmt, 1, sinceTS)
            sqlite3_bind_double(stmt, 2, untilTS)
            sqlite3_bind_int(stmt, 3, Int32(max(5, limit / 2)))
            while sqlite3_step(stmt) == SQLITE_ROW {
                out.append([
                    "signal": "nxdomain_spike",
                    "process_name": colText(stmt, 0),
                    "process_path": colText(stmt, 1),
                    "nxdomain_queries": sqlite3_column_int64(stmt, 2),
                    "unique_nxdomain_domains": sqlite3_column_int64(stmt, 3),
                    "last_seen": iso.string(from: Date(timeIntervalSince1970: sqlite3_column_double(stmt, 4)))
                ])
            }
        }

        return Array(out.prefix(limit))
    }

    private func detectDNSBypassLocked(sinceTS: Double, untilTS: Double, limit: Int, iso: ISO8601DateFormatter) -> [[String: Any]] {
        let sql = """
        SELECT p.name, p.path, p.signing_id, f.remote_ip, f.remote_hostname, f.remote_port, f.protocol,
               COUNT(*) AS hits, SUM(f.bytes_out) AS out_bytes, MAX(f.ts) AS last_ts
        FROM flows f
        JOIN processes p ON p.id = f.process_id
        WHERE f.ts >= ?1 AND f.ts <= ?2 AND f.direction = 'outbound'
          AND (f.remote_hostname IS NULL OR f.dns_correlated = 'no_dns_raw_ip' OR f.remote_port = 853)
        GROUP BY p.id, f.remote_ip, f.remote_port, f.protocol
        ORDER BY hits DESC
        LIMIT ?3;
        """
        guard let stmt = prepareLocked(sql) else { return [] }
        defer { sqlite3_finalize(stmt) }
        sqlite3_bind_double(stmt, 1, sinceTS)
        sqlite3_bind_double(stmt, 2, untilTS)
        sqlite3_bind_int(stmt, 3, Int32(limit * 2))

        var out: [[String: Any]] = []
        while sqlite3_step(stmt) == SQLITE_ROW {
            let ip = colText(stmt, 3)
            if RuleEngine.isPrivateOrLocalIP(ip) { continue }
            let host = colOptText(stmt, 4)
            let port = sqlite3_column_int(stmt, 5)
            let isHardcodedDoH = (Self.knownPublicDNSIPs.contains(ip) || host.map { Self.knownDoHDomains.contains($0.lowercased()) } == true)
                && (port == 443 || port == 853 || port == 53)
            var item: [String: Any] = [
                "signal": isHardcodedDoH ? "hardcoded_doh_dot_bypass" : "raw_ip_no_dns",
                "process_name": colText(stmt, 0),
                "process_path": colText(stmt, 1),
                "remote_ip": ip,
                "remote_port": port,
                "protocol": colText(stmt, 6),
                "hits": sqlite3_column_int64(stmt, 7),
                "bytes_out": sqlite3_column_int64(stmt, 8),
                "last_seen": iso.string(from: Date(timeIntervalSince1970: sqlite3_column_double(stmt, 9)))
            ]
            if let sig = colOptText(stmt, 2) { item["signing_id"] = sig }
            if let host { item["remote_hostname"] = host }
            out.append(item)
            if out.count >= limit { break }
        }
        return out
    }

    private func detectBinaryDriftLocked(sinceTS: Double, untilTS: Double, limit: Int, iso: ISO8601DateFormatter) -> [[String: Any]] {
        let sql = """
        SELECT path, COUNT(*) AS variants, MAX(last_seen) AS latest
        FROM binary_sightings
        GROUP BY path
        HAVING variants > 1 AND latest >= ?1 AND latest <= ?2
        ORDER BY latest DESC
        LIMIT ?3;
        """
        guard let stmt = prepareLocked(sql) else { return [] }
        defer { sqlite3_finalize(stmt) }
        sqlite3_bind_double(stmt, 1, sinceTS)
        sqlite3_bind_double(stmt, 2, untilTS)
        sqlite3_bind_int(stmt, 3, Int32(limit))

        var paths: [(String, Int64)] = []
        while sqlite3_step(stmt) == SQLITE_ROW {
            paths.append((colText(stmt, 0), sqlite3_column_int64(stmt, 1)))
        }

        let detailSQL = """
        SELECT sha256, signing_id, team_id, is_ad_hoc, first_seen, last_seen, sighting_count
        FROM binary_sightings WHERE path = ?1 ORDER BY last_seen DESC LIMIT 10;
        """
        var out: [[String: Any]] = []
        for (path, variants) in paths {
            var sightings: [[String: Any]] = []
            if let dStmt = prepareLocked(detailSQL) {
                defer { sqlite3_finalize(dStmt) }
                bindText(dStmt, 1, path)
                while sqlite3_step(dStmt) == SQLITE_ROW {
                    sightings.append([
                        "sha256": colText(dStmt, 0),
                        "signing_id": colText(dStmt, 1),
                        "team_id": colText(dStmt, 2),
                        "is_ad_hoc": sqlite3_column_int(dStmt, 3) != 0,
                        "first_seen": iso.string(from: Date(timeIntervalSince1970: sqlite3_column_double(dStmt, 4))),
                        "last_seen": iso.string(from: Date(timeIntervalSince1970: sqlite3_column_double(dStmt, 5))),
                        "sighting_count": sqlite3_column_int64(dStmt, 6)
                    ])
                }
            }
            out.append([
                "path": path,
                "distinct_variants": variants,
                "sightings": sightings
            ])
        }
        return out
    }

    private func detectSuspiciousProcsLocked(sinceTS: Double, untilTS: Double, limit: Int, iso: ISO8601DateFormatter) -> [[String: Any]] {
        let sql = """
        SELECT p.name, p.path, p.signing_id, p.is_ad_hoc_signed, p.is_platform_binary,
               MAX(f.ancestry) AS ancestry, MAX(f.command_line) AS cmd,
               COUNT(*) AS flows, COUNT(DISTINCT COALESCE(f.registrable_domain, f.remote_ip)) AS unique_targets,
               SUM(f.bytes_out) AS out_bytes, MAX(f.ts) AS last_ts
        FROM flows f
        JOIN processes p ON p.id = f.process_id
        WHERE f.ts >= ?1 AND f.ts <= ?2 AND f.direction = 'outbound'
          AND (p.is_ad_hoc_signed = 1
               OR p.signing_id IS NULL
               OR LOWER(p.path) LIKE '/tmp/%'
               OR LOWER(p.path) LIKE '/private/tmp/%'
               OR LOWER(p.path) LIKE '%/downloads/%'
               OR LOWER(p.path) LIKE '%/desktop/%'
               OR LOWER(COALESCE(f.reason, '')) LIKE '%suspicious%'
               OR LOWER(COALESCE(f.reason, '')) LIKE '%script%'
               OR LOWER(COALESCE(f.reason, '')) LIKE '%unsigned%')
        GROUP BY p.id
        ORDER BY out_bytes DESC, flows DESC
        LIMIT ?3;
        """
        guard let stmt = prepareLocked(sql) else { return [] }
        defer { sqlite3_finalize(stmt) }
        sqlite3_bind_double(stmt, 1, sinceTS)
        sqlite3_bind_double(stmt, 2, untilTS)
        sqlite3_bind_int(stmt, 3, Int32(limit))
        var out: [[String: Any]] = []
        while sqlite3_step(stmt) == SQLITE_ROW {
            var item: [String: Any] = [
                "process_name": colText(stmt, 0),
                "process_path": colText(stmt, 1),
                "is_ad_hoc": sqlite3_column_int(stmt, 3) != 0,
                "is_platform_binary": sqlite3_column_int(stmt, 4) != 0,
                "flows": sqlite3_column_int64(stmt, 7),
                "unique_targets": sqlite3_column_int64(stmt, 8),
                "bytes_out": sqlite3_column_int64(stmt, 9),
                "last_seen": iso.string(from: Date(timeIntervalSince1970: sqlite3_column_double(stmt, 10)))
            ]
            if let sig = colOptText(stmt, 2) { item["signing_id"] = sig }
            if let anc = colOptText(stmt, 5) { item["ancestry"] = anc }
            if let cmd = colOptText(stmt, 6) { item["sample_command_line"] = cmd }
            out.append(item)
        }
        return out
    }

    private func detectPortScanLocked(sinceTS: Double, untilTS: Double, limit: Int) -> [[String: Any]] {
        let sql = """
        SELECT p.name, p.path, p.signing_id,
               COUNT(DISTINCT f.remote_port) AS distinct_ports,
               COUNT(DISTINCT f.remote_ip) AS distinct_ips,
               COUNT(*) AS total_flows,
               SUM(CASE WHEN f.action NOT LIKE '%allowed%' THEN 1 ELSE 0 END) AS denies
        FROM flows f
        JOIN processes p ON p.id = f.process_id
        WHERE f.ts >= ?1 AND f.ts <= ?2 AND f.direction = 'outbound'
        GROUP BY p.id
        HAVING distinct_ports >= 12 OR (distinct_ips >= 20 AND distinct_ports <= 3)
        ORDER BY distinct_ports DESC, distinct_ips DESC
        LIMIT ?3;
        """
        guard let stmt = prepareLocked(sql) else { return [] }
        defer { sqlite3_finalize(stmt) }
        sqlite3_bind_double(stmt, 1, sinceTS)
        sqlite3_bind_double(stmt, 2, untilTS)
        sqlite3_bind_int(stmt, 3, Int32(limit))
        var out: [[String: Any]] = []
        while sqlite3_step(stmt) == SQLITE_ROW {
            var item: [String: Any] = [
                "process_name": colText(stmt, 0),
                "process_path": colText(stmt, 1),
                "distinct_ports": sqlite3_column_int64(stmt, 3),
                "distinct_ips": sqlite3_column_int64(stmt, 4),
                "total_flows": sqlite3_column_int64(stmt, 5),
                "denies": sqlite3_column_int64(stmt, 6)
            ]
            if let sig = colOptText(stmt, 2) { item["signing_id"] = sig }
            out.append(item)
        }
        return out
    }

    private func detectDenyBurstsLocked(sinceTS: Double, untilTS: Double, limit: Int, iso: ISO8601DateFormatter) -> [[String: Any]] {
        let sql = """
        SELECT p.name, p.path, p.signing_id,
               COALESCE(f.remote_hostname, f.remote_ip) AS target,
               f.remote_port, COUNT(*) AS deny_count, MAX(f.reason) AS reason, MAX(f.ts) AS last_ts
        FROM flows f
        JOIN processes p ON p.id = f.process_id
        WHERE f.ts >= ?1 AND f.ts <= ?2 AND f.action NOT LIKE '%allowed%'
        GROUP BY p.id, target, f.remote_port
        HAVING deny_count >= 5
        ORDER BY deny_count DESC
        LIMIT ?3;
        """
        guard let stmt = prepareLocked(sql) else { return [] }
        defer { sqlite3_finalize(stmt) }
        sqlite3_bind_double(stmt, 1, sinceTS)
        sqlite3_bind_double(stmt, 2, untilTS)
        sqlite3_bind_int(stmt, 3, Int32(limit))
        var out: [[String: Any]] = []
        while sqlite3_step(stmt) == SQLITE_ROW {
            var item: [String: Any] = [
                "process_name": colText(stmt, 0),
                "process_path": colText(stmt, 1),
                "target": colText(stmt, 3),
                "port": sqlite3_column_int(stmt, 4),
                "deny_count": sqlite3_column_int64(stmt, 5),
                "last_seen": iso.string(from: Date(timeIntervalSince1970: sqlite3_column_double(stmt, 7)))
            ]
            if let sig = colOptText(stmt, 2) { item["signing_id"] = sig }
            if let r = colOptText(stmt, 6) { item["reason"] = r }
            out.append(item)
        }
        return out
    }

    private func detectInboundLocked(sinceTS: Double, untilTS: Double, limit: Int, iso: ISO8601DateFormatter) -> [[String: Any]] {
        let sql = """
        SELECT p.name, p.path, p.signing_id, f.remote_ip, f.local_port, f.protocol,
               COUNT(*) AS connects, SUM(f.bytes_in) AS in_bytes, SUM(f.bytes_out) AS out_bytes, MAX(f.ts) AS last_ts
        FROM flows f
        JOIN processes p ON p.id = f.process_id
        WHERE f.ts >= ?1 AND f.ts <= ?2 AND f.direction = 'inbound'
        GROUP BY p.id, f.remote_ip, f.local_port, f.protocol
        ORDER BY last_ts DESC
        LIMIT ?3;
        """
        guard let stmt = prepareLocked(sql) else { return [] }
        defer { sqlite3_finalize(stmt) }
        sqlite3_bind_double(stmt, 1, sinceTS)
        sqlite3_bind_double(stmt, 2, untilTS)
        sqlite3_bind_int(stmt, 3, Int32(limit))
        var out: [[String: Any]] = []
        while sqlite3_step(stmt) == SQLITE_ROW {
            var item: [String: Any] = [
                "process_name": colText(stmt, 0),
                "process_path": colText(stmt, 1),
                "remote_ip": colText(stmt, 3),
                "protocol": colText(stmt, 5),
                "connects": sqlite3_column_int64(stmt, 6),
                "bytes_in": sqlite3_column_int64(stmt, 7),
                "bytes_out": sqlite3_column_int64(stmt, 8),
                "last_seen": iso.string(from: Date(timeIntervalSince1970: sqlite3_column_double(stmt, 9)))
            ]
            if let sig = colOptText(stmt, 2) { item["signing_id"] = sig }
            if sqlite3_column_type(stmt, 4) != SQLITE_NULL {
                item["local_port"] = sqlite3_column_int(stmt, 4)
            }
            out.append(item)
        }
        return out
    }

    // MARK: - Process Deep-Dive Timeline & Baseline Lookup

    public func processTimeline(
        process: String?,
        pid: Int32?,
        since: Date,
        until: Date = Date(),
        limit: Int = 100
    ) -> [String: Any] {
        queue.sync {
            guard db != nil else { return ["error": "telemetry database unavailable"] }
            let clampedLimit = min(max(limit, 1), 300)
            let iso = ISO8601DateFormatter()
            let sinceTS = since.timeIntervalSince1970
            let untilTS = until.timeIntervalSince1970

            // Find matching processes
            var procRows: [[String: Any]] = []
            var matchedStableKeys: [String] = []
            var matchedPaths: [String] = []
            var matchedProcIDs: [Int64] = []

            if let pid {
                let sql = """
                SELECT DISTINCT p.id, p.stable_key, p.path, p.name, p.bundle_id, p.signing_id, p.team_id,
                       p.is_platform_binary, p.is_ad_hoc_signed, p.uid, p.first_seen, p.last_seen, p.last_sha256, p.last_ancestry
                FROM processes p
                JOIN flows f ON f.process_id = p.id
                WHERE f.pid = ?1 AND f.ts >= ?2 AND f.ts <= ?3
                LIMIT 10;
                """
                if let stmt = prepareLocked(sql) {
                    defer { sqlite3_finalize(stmt) }
                    sqlite3_bind_int(stmt, 1, pid)
                    sqlite3_bind_double(stmt, 2, sinceTS)
                    sqlite3_bind_double(stmt, 3, untilTS)
                    while sqlite3_step(stmt) == SQLITE_ROW {
                        let id = sqlite3_column_int64(stmt, 0)
                        let key = colText(stmt, 1)
                        let path = colText(stmt, 2)
                        matchedProcIDs.append(id)
                        matchedStableKeys.append(key)
                        matchedPaths.append(path)
                        procRows.append(encodeProcessSummaryRow(stmt, iso: iso))
                    }
                }
            } else if let proc = process?.trimmingCharacters(in: .whitespacesAndNewlines), !proc.isEmpty {
                let pat = "%\(proc.lowercased())%"
                let sql = """
                SELECT id, stable_key, path, name, bundle_id, signing_id, team_id,
                       is_platform_binary, is_ad_hoc_signed, uid, first_seen, last_seen, last_sha256, last_ancestry
                FROM processes
                WHERE LOWER(name) LIKE ?1 OR LOWER(path) LIKE ?1 OR LOWER(COALESCE(signing_id, '')) LIKE ?1 OR LOWER(stable_key) = ?2
                ORDER BY last_seen DESC
                LIMIT 10;
                """
                if let stmt = prepareLocked(sql) {
                    defer { sqlite3_finalize(stmt) }
                    bindText(stmt, 1, pat)
                    bindText(stmt, 2, proc.lowercased())
                    while sqlite3_step(stmt) == SQLITE_ROW {
                        let id = sqlite3_column_int64(stmt, 0)
                        let key = colText(stmt, 1)
                        let path = colText(stmt, 2)
                        matchedProcIDs.append(id)
                        matchedStableKeys.append(key)
                        matchedPaths.append(path)
                        procRows.append(encodeProcessSummaryRow(stmt, iso: iso))
                    }
                }
            }

            guard !matchedProcIDs.isEmpty else {
                return [
                    "matched_processes": [],
                    "connections": [],
                    "dns_queries": [],
                    "baseline_domains": [],
                    "binary_sightings": []
                ]
            }

            let idList = matchedProcIDs.map(String.init).joined(separator: ",")

            // Recent flows for matched processes
            var flowClause = "f.process_id IN (\(idList)) AND f.ts >= ?1 AND f.ts <= ?2"
            if let pid { flowClause += " AND f.pid = \(pid)" }
            let flowSQL = """
            SELECT f.ts, f.direction, f.remote_ip, f.remote_hostname, f.remote_port, f.protocol,
                   f.action, f.reason, f.state, f.bytes_out, f.bytes_in, f.duration_ms,
                   f.ja4, f.tls_version, f.tls_alpn, f.http_method, f.http_path, f.protocol_hint,
                   f.dns_correlated, f.via_vpn, f.pid, f.command_line, f.ancestry
            FROM flows f
            WHERE \(flowClause)
            ORDER BY f.ts DESC
            LIMIT ?3;
            """
            var flowsOut: [[String: Any]] = []
            var totalBytesOut: Int64 = 0
            var totalBytesIn: Int64 = 0
            if let stmt = prepareLocked(flowSQL) {
                defer { sqlite3_finalize(stmt) }
                sqlite3_bind_double(stmt, 1, sinceTS)
                sqlite3_bind_double(stmt, 2, untilTS)
                sqlite3_bind_int(stmt, 3, Int32(clampedLimit))
                while sqlite3_step(stmt) == SQLITE_ROW {
                    let bOut = sqlite3_column_int64(stmt, 9)
                    let bIn = sqlite3_column_int64(stmt, 10)
                    totalBytesOut += bOut
                    totalBytesIn += bIn
                    var item: [String: Any] = [
                        "timestamp": iso.string(from: Date(timeIntervalSince1970: sqlite3_column_double(stmt, 0))),
                        "direction": colText(stmt, 1),
                        "remote_ip": colText(stmt, 2),
                        "remote_port": sqlite3_column_int(stmt, 4),
                        "protocol": colText(stmt, 5),
                        "action": colText(stmt, 6),
                        "state": colText(stmt, 8),
                        "bytes_out": bOut,
                        "bytes_in": bIn,
                        "via_vpn": sqlite3_column_int(stmt, 19) != 0,
                        "pid": sqlite3_column_int(stmt, 20)
                    ]
                    if let h = colOptText(stmt, 3) { item["remote_hostname"] = h }
                    if let r = colOptText(stmt, 7) { item["reason"] = r }
                    if sqlite3_column_type(stmt, 11) != SQLITE_NULL { item["duration_ms"] = sqlite3_column_int64(stmt, 11) }
                    if let v = colOptText(stmt, 12) { item["ja4"] = v }
                    if let v = colOptText(stmt, 13) { item["tls_version"] = v }
                    if let v = colOptText(stmt, 14) { item["tls_alpn"] = v }
                    if let v = colOptText(stmt, 15) { item["http_method"] = v }
                    if let v = colOptText(stmt, 16) { item["http_path"] = v }
                    if let v = colOptText(stmt, 17) { item["protocol_hint"] = v }
                    if let v = colOptText(stmt, 18) { item["dns_correlated"] = v }
                    if let v = colOptText(stmt, 21) { item["command_line"] = v }
                    if let v = colOptText(stmt, 22) { item["ancestry"] = v }
                    flowsOut.append(item)
                }
            }

            // Recent DNS for matched processes
            var dnsClause = "d.process_id IN (\(idList)) AND d.ts >= ?1 AND d.ts <= ?2"
            if let pid { dnsClause += " AND d.pid = \(pid)" }
            let dnsSQL = """
            SELECT d.ts, d.domain, d.query_type, d.action, d.rcode, d.resolved_ips, d.subdomain_entropy, d.latency_ms
            FROM dns_queries d
            WHERE \(dnsClause)
            ORDER BY d.ts DESC
            LIMIT ?3;
            """
            var dnsOut: [[String: Any]] = []
            if let stmt = prepareLocked(dnsSQL) {
                defer { sqlite3_finalize(stmt) }
                sqlite3_bind_double(stmt, 1, sinceTS)
                sqlite3_bind_double(stmt, 2, untilTS)
                sqlite3_bind_int(stmt, 3, Int32(clampedLimit))
                while sqlite3_step(stmt) == SQLITE_ROW {
                    var item: [String: Any] = [
                        "timestamp": iso.string(from: Date(timeIntervalSince1970: sqlite3_column_double(stmt, 0))),
                        "domain": colText(stmt, 1),
                        "query_type": colText(stmt, 2),
                        "action": colText(stmt, 3),
                        "latency_ms": (sqlite3_column_double(stmt, 7) * 10).rounded() / 10
                    ]
                    if let rc = colOptText(stmt, 4) { item["rcode"] = rc }
                    if let ips = colOptText(stmt, 5) { item["resolved_ips"] = ips }
                    if sqlite3_column_type(stmt, 6) != SQLITE_NULL {
                        item["subdomain_entropy"] = (sqlite3_column_double(stmt, 6) * 1000).rounded() / 1000
                    }
                    dnsOut.append(item)
                }
            }

            // Lifetime seen_pairs baseline for matched stable keys
            var baselines: [[String: Any]] = []
            for key in matchedStableKeys.prefix(5) {
                let bSQL = """
                SELECT target_domain, first_seen, last_seen, total_connects, total_denies, total_bytes_out, total_bytes_in, ports_seen, ja4_seen
                FROM seen_pairs
                WHERE process_stable_key = ?1
                ORDER BY total_bytes_out DESC, total_connects DESC
                LIMIT 50;
                """
                if let stmt = prepareLocked(bSQL) {
                    defer { sqlite3_finalize(stmt) }
                    bindText(stmt, 1, key)
                    while sqlite3_step(stmt) == SQLITE_ROW {
                        baselines.append([
                            "process_key": key,
                            "target_domain": colText(stmt, 0),
                            "first_seen": iso.string(from: Date(timeIntervalSince1970: sqlite3_column_double(stmt, 1))),
                            "last_seen": iso.string(from: Date(timeIntervalSince1970: sqlite3_column_double(stmt, 2))),
                            "total_connects": sqlite3_column_int64(stmt, 3),
                            "total_denies": sqlite3_column_int64(stmt, 4),
                            "total_bytes_out": sqlite3_column_int64(stmt, 5),
                            "total_bytes_in": sqlite3_column_int64(stmt, 6),
                            "ports_seen": colText(stmt, 7),
                            "ja4_seen": colText(stmt, 8)
                        ])
                    }
                }
            }

            // Binary hash sightings for matched paths
            var sightings: [[String: Any]] = []
            for path in Set(matchedPaths) {
                let sSQL = """
                SELECT path, sha256, signing_id, team_id, is_ad_hoc, first_seen, last_seen, sighting_count
                FROM binary_sightings WHERE path = ?1 ORDER BY last_seen DESC LIMIT 10;
                """
                if let stmt = prepareLocked(sSQL) {
                    defer { sqlite3_finalize(stmt) }
                    bindText(stmt, 1, path)
                    while sqlite3_step(stmt) == SQLITE_ROW {
                        sightings.append([
                            "path": colText(stmt, 0),
                            "sha256": colText(stmt, 1),
                            "signing_id": colText(stmt, 2),
                            "team_id": colText(stmt, 3),
                            "is_ad_hoc": sqlite3_column_int(stmt, 4) != 0,
                            "first_seen": iso.string(from: Date(timeIntervalSince1970: sqlite3_column_double(stmt, 5))),
                            "last_seen": iso.string(from: Date(timeIntervalSince1970: sqlite3_column_double(stmt, 6))),
                            "sighting_count": sqlite3_column_int64(stmt, 7)
                        ])
                    }
                }
            }

            return [
                "window_since": iso.string(from: since),
                "window_until": iso.string(from: until),
                "matched_processes": procRows,
                "window_bytes_out": totalBytesOut,
                "window_bytes_in": totalBytesIn,
                "connection_count": flowsOut.count,
                "dns_count": dnsOut.count,
                "connections": flowsOut,
                "dns_queries": dnsOut,
                "baseline_domains": baselines,
                "binary_sightings": sightings
            ]
        }
    }

    public func baselineLookup(process: String?, host: String?, limit: Int = 50) -> [[String: Any]] {
        queue.sync {
            guard db != nil else { return [] }
            let clampedLimit = min(max(limit, 1), 200)
            var clauses: [String] = []
            var binds: [SQLBindValue] = []

            if let proc = process?.trimmingCharacters(in: .whitespacesAndNewlines), !proc.isEmpty {
                let pat = "%\(proc.lowercased())%"
                clauses.append("(LOWER(s.process_stable_key) LIKE ? OR LOWER(COALESCE(p.name, '')) LIKE ? OR LOWER(COALESCE(p.path, '')) LIKE ?)")
                binds.append(contentsOf: [.text(pat), .text(pat), .text(pat)])
            }
            if let host = host?.trimmingCharacters(in: .whitespacesAndNewlines), !host.isEmpty {
                let norm = RuleEngine.registrableDomainName(for: host)
                clauses.append("(LOWER(s.target_domain) = ? OR LOWER(s.target_domain) LIKE ?)")
                binds.append(contentsOf: [.text(norm), .text("%\(host.lowercased())%")])
            }

            let whereClause = clauses.isEmpty ? "" : "WHERE " + clauses.joined(separator: " AND ")
            let sql = """
            SELECT s.process_stable_key, COALESCE(p.name, s.process_stable_key), COALESCE(p.path, ''),
                   p.signing_id, s.target_domain, s.first_seen, s.last_seen,
                   s.total_connects, s.total_denies, s.total_bytes_out, s.total_bytes_in,
                   s.ports_seen, s.ja4_seen
            FROM seen_pairs s
            LEFT JOIN processes p ON p.stable_key = s.process_stable_key
            \(whereClause)
            ORDER BY s.last_seen DESC
            LIMIT ?;
            """
            binds.append(.int64(Int64(clampedLimit)))

            guard let stmt = prepareLocked(sql) else { return [] }
            defer { sqlite3_finalize(stmt) }
            bindAll(stmt, binds)

            let iso = ISO8601DateFormatter()
            var out: [[String: Any]] = []
            while sqlite3_step(stmt) == SQLITE_ROW {
                var row: [String: Any] = [
                    "process_key": colText(stmt, 0),
                    "process_name": colText(stmt, 1),
                    "process_path": colText(stmt, 2),
                    "target_domain": colText(stmt, 4),
                    "first_seen": iso.string(from: Date(timeIntervalSince1970: sqlite3_column_double(stmt, 5))),
                    "last_seen": iso.string(from: Date(timeIntervalSince1970: sqlite3_column_double(stmt, 6))),
                    "total_connects": sqlite3_column_int64(stmt, 7),
                    "total_denies": sqlite3_column_int64(stmt, 8),
                    "total_bytes_out": sqlite3_column_int64(stmt, 9),
                    "total_bytes_in": sqlite3_column_int64(stmt, 10),
                    "ports_seen": colText(stmt, 11),
                    "ja4_seen": colText(stmt, 12)
                ]
                if let sig = colOptText(stmt, 3) { row["signing_id"] = sig }
                out.append(row)
            }
            return out
        }
    }

    // MARK: - Maintenance, Pruning & Stats

    public func pruneExpiredData(now: Date = Date()) {
        queue.sync {
            guard db != nil else { return }
            let rawCutoff = now.addingTimeInterval(-Double(rawRetentionDays) * 86_400).timeIntervalSince1970
            let hourlyCutoff = Int64(floor(now.addingTimeInterval(-Double(hourlyRetentionDays) * 86_400).timeIntervalSince1970 / 3600.0)) * 3600

            execLocked("BEGIN IMMEDIATE;")
            deleteOlderThanLocked(table: "flows", col: "ts", cutoff: rawCutoff)
            deleteOlderThanLocked(table: "dns_queries", col: "ts", cutoff: rawCutoff)
            deleteOlderThanLocked(table: "traffic_hourly", col: "hour_bucket", cutoff: Double(hourlyCutoff))
            deleteOlderThanLocked(table: "dns_hourly", col: "hour_bucket", cutoff: Double(hourlyCutoff))
            execLocked("COMMIT;")

            // Enforce hard disk-size cap by trimming oldest 20% of hot rows if over budget.
            var size = currentFileSizeBytes()
            if size > maxSizeBytes {
                execLocked("BEGIN IMMEDIATE;")
                execLocked("DELETE FROM flows WHERE id IN (SELECT id FROM flows ORDER BY ts ASC LIMIT (SELECT MAX(1, COUNT(*) / 5) FROM flows));")
                execLocked("DELETE FROM dns_queries WHERE id IN (SELECT id FROM dns_queries ORDER BY ts ASC LIMIT (SELECT MAX(1, COUNT(*) / 5) FROM dns_queries));")
                execLocked("COMMIT;")
                execLocked("PRAGMA incremental_vacuum(2000);")
                execLocked("PRAGMA wal_checkpoint(TRUNCATE);")
                size = currentFileSizeBytes()
                Self.logger.info("Telemetry DB pruned for size cap; new size=\(size) bytes")
            } else {
                execLocked("PRAGMA incremental_vacuum(500);")
            }
        }
    }

    public func stats() -> TelemetryDBStats {
        queue.sync {
            TelemetryDBStats(
                path: databaseURL.path,
                sizeBytes: currentFileSizeBytes(),
                maxSizeBytes: maxSizeBytes,
                rawRetentionDays: rawRetentionDays,
                hourlyRetentionDays: hourlyRetentionDays,
                flowCount: scalarInt64Locked("SELECT COUNT(*) FROM flows;"),
                dnsCount: scalarInt64Locked("SELECT COUNT(*) FROM dns_queries;"),
                hourlyTrafficRows: scalarInt64Locked("SELECT COUNT(*) FROM traffic_hourly;"),
                hourlyDNSRows: scalarInt64Locked("SELECT COUNT(*) FROM dns_hourly;"),
                processCount: scalarInt64Locked("SELECT COUNT(*) FROM processes;"),
                seenPairsCount: scalarInt64Locked("SELECT COUNT(*) FROM seen_pairs;"),
                binarySightingsCount: scalarInt64Locked("SELECT COUNT(*) FROM binary_sightings;"),
                oldestFlowAt: scalarDateLocked("SELECT MIN(ts) FROM flows;"),
                newestFlowAt: scalarDateLocked("SELECT MAX(ts) FROM flows;"),
                oldestDNSAt: scalarDateLocked("SELECT MIN(ts) FROM dns_queries;"),
                newestDNSAt: scalarDateLocked("SELECT MAX(ts) FROM dns_queries;"),
                oldestHourlyAt: scalarDateLocked("SELECT MIN(hour_bucket) FROM traffic_hourly;"),
                totalBytesOutRecorded: scalarInt64Locked("SELECT COALESCE(SUM(bytes_out), 0) FROM traffic_hourly;"),
                totalBytesInRecorded: scalarInt64Locked("SELECT COALESCE(SUM(bytes_in), 0) FROM traffic_hourly;")
            )
        }
    }

    // MARK: - SQLite Helpers

    private enum SQLBindValue {
        case text(String)
        case int64(Int64)
        case double(Double)
    }

    private func prepareLocked(_ sql: String) -> OpaquePointer? {
        guard let db else { return nil }
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            let msg = String(cString: sqlite3_errmsg(db))
            Self.logger.error("SQLite prepare error: \(msg, privacy: .public)")
            return nil
        }
        return stmt
    }

    private func bindText(_ stmt: OpaquePointer, _ idx: Int32, _ value: String) {
        sqlite3_bind_text(stmt, idx, value, -1, sqliteTransient)
    }

    private func bindOptText(_ stmt: OpaquePointer, _ idx: Int32, _ value: String?) {
        if let value {
            sqlite3_bind_text(stmt, idx, value, -1, sqliteTransient)
        } else {
            sqlite3_bind_null(stmt, idx)
        }
    }

    private func bindAll(_ stmt: OpaquePointer, _ values: [SQLBindValue]) {
        for (i, val) in values.enumerated() {
            let idx = Int32(i + 1)
            switch val {
            case .text(let s): bindText(stmt, idx, s)
            case .int64(let n): sqlite3_bind_int64(stmt, idx, n)
            case .double(let d): sqlite3_bind_double(stmt, idx, d)
            }
        }
    }

    private func colText(_ stmt: OpaquePointer, _ idx: Int32) -> String {
        guard let cStr = sqlite3_column_text(stmt, idx) else { return "" }
        return String(cString: cStr)
    }

    private func colOptText(_ stmt: OpaquePointer, _ idx: Int32) -> String? {
        guard sqlite3_column_type(stmt, idx) != SQLITE_NULL,
              let cStr = sqlite3_column_text(stmt, idx) else { return nil }
        return String(cString: cStr)
    }

    private func scalarInt64Locked(_ sql: String) -> Int64 {
        guard let stmt = prepareLocked(sql) else { return 0 }
        defer { sqlite3_finalize(stmt) }
        return sqlite3_step(stmt) == SQLITE_ROW ? sqlite3_column_int64(stmt, 0) : 0
    }

    private func scalarDateLocked(_ sql: String) -> Date? {
        guard let stmt = prepareLocked(sql) else { return nil }
        defer { sqlite3_finalize(stmt) }
        guard sqlite3_step(stmt) == SQLITE_ROW, sqlite3_column_type(stmt, 0) != SQLITE_NULL else { return nil }
        return Date(timeIntervalSince1970: sqlite3_column_double(stmt, 0))
    }

    private func deleteOlderThanLocked(table: String, col: String, cutoff: Double) {
        guard let stmt = prepareLocked("DELETE FROM \(table) WHERE \(col) < ?1;") else { return }
        defer { sqlite3_finalize(stmt) }
        sqlite3_bind_double(stmt, 1, cutoff)
        sqlite3_step(stmt)
    }

    private func currentFileSizeBytes() -> Int64 {
        let fm = FileManager.default
        let paths = [databaseURL.path, databaseURL.path + "-wal", databaseURL.path + "-shm"]
        var total: Int64 = 0
        for p in paths {
            if let attrs = try? fm.attributesOfItem(atPath: p),
               let size = (attrs[.size] as? NSNumber)?.int64Value {
                total += size
            }
        }
        return total
    }

    private func encodeProcessSummaryRow(_ stmt: OpaquePointer, iso: ISO8601DateFormatter) -> [String: Any] {
        var row: [String: Any] = [
            "stable_key": colText(stmt, 1),
            "path": colText(stmt, 2),
            "name": colText(stmt, 3),
            "is_platform_binary": sqlite3_column_int(stmt, 7) != 0,
            "is_ad_hoc_signed": sqlite3_column_int(stmt, 8) != 0,
            "first_seen": iso.string(from: Date(timeIntervalSince1970: sqlite3_column_double(stmt, 10))),
            "last_seen": iso.string(from: Date(timeIntervalSince1970: sqlite3_column_double(stmt, 11)))
        ]
        if let v = colOptText(stmt, 4) { row["bundle_id"] = v }
        if let v = colOptText(stmt, 5) { row["signing_id"] = v }
        if let v = colOptText(stmt, 6) { row["team_id"] = v }
        if sqlite3_column_type(stmt, 9) != SQLITE_NULL { row["uid"] = sqlite3_column_int64(stmt, 9) }
        if let v = colOptText(stmt, 12) { row["last_sha256"] = v }
        if let v = colOptText(stmt, 13) { row["last_ancestry"] = v }
        return row
    }

    private func decodeConnectionRow(_ stmt: OpaquePointer) -> ConnectionEvent {
        let id = UUID(uuidString: colText(stmt, 0)) ?? UUID()
        let flowID = colOptText(stmt, 1).flatMap(UUID.init(uuidString:))
        let ts = Date(timeIntervalSince1970: sqlite3_column_double(stmt, 2))
        let closedAt: Date? = sqlite3_column_type(stmt, 3) != SQLITE_NULL
            ? Date(timeIntervalSince1970: sqlite3_column_double(stmt, 3))
            : nil
        let durationMs: Int64? = sqlite3_column_type(stmt, 4) != SQLITE_NULL
            ? sqlite3_column_int64(stmt, 4)
            : nil

        let uid: UInt32? = sqlite3_column_type(stmt, 13) != SQLITE_NULL
            ? UInt32(max(0, sqlite3_column_int64(stmt, 13)))
            : nil
        let ancestry: [String]? = colOptText(stmt, 17).flatMap { str in
            guard let data = str.data(using: .utf8) else { return nil }
            return try? JSONSerialization.jsonObject(with: data) as? [String]
        }

        let proc = ProcessIdentity(
            pid: sqlite3_column_int(stmt, 5),
            path: colText(stmt, 6),
            name: colText(stmt, 7),
            bundleID: colOptText(stmt, 8),
            signingID: colOptText(stmt, 9),
            teamID: colOptText(stmt, 10),
            isPlatformBinary: sqlite3_column_int(stmt, 11) != 0,
            isAdHocSigned: sqlite3_column_int(stmt, 12) != 0,
            parentPath: colOptText(stmt, 15),
            parentName: colOptText(stmt, 14),
            responsiblePath: colOptText(stmt, 16),
            commandLine: colOptText(stmt, 18),
            uid: uid,
            ancestry: ancestry,
            binarySHA256: colOptText(stmt, 19)
        )

        let localPort: UInt16? = sqlite3_column_type(stmt, 21) != SQLITE_NULL
            ? UInt16(clamping: sqlite3_column_int(stmt, 21))
            : nil

        return ConnectionEvent(
            id: id,
            flowID: flowID,
            timestamp: ts,
            closedAt: closedAt,
            durationMs: durationMs,
            process: proc,
            direction: colText(stmt, 20),
            localPort: localPort,
            remoteIP: colText(stmt, 22),
            remoteHostname: colOptText(stmt, 23),
            hostnameSource: colOptText(stmt, 24),
            dnsCorrelated: colOptText(stmt, 25),
            remotePort: UInt16(clamping: sqlite3_column_int(stmt, 26)),
            networkProtocol: colText(stmt, 27),
            action: colText(stmt, 28),
            matchedRuleID: colOptText(stmt, 29).flatMap(UUID.init(uuidString:)),
            reason: colOptText(stmt, 30),
            state: colText(stmt, 31),
            viaVPN: sqlite3_column_int(stmt, 32) != 0,
            bytesOut: sqlite3_column_int64(stmt, 33),
            bytesIn: sqlite3_column_int64(stmt, 34),
            tlsVersion: colOptText(stmt, 35),
            tlsALPN: colOptText(stmt, 36),
            ja4: colOptText(stmt, 37),
            httpMethod: colOptText(stmt, 38),
            httpPath: colOptText(stmt, 39),
            httpUserAgent: colOptText(stmt, 40),
            protocolHint: colOptText(stmt, 41),
            protocolBanner: colOptText(stmt, 42)
        )
    }

    private func decodeDNSRow(_ stmt: OpaquePointer) -> DNSLogEntry {
        let id = UUID(uuidString: colText(stmt, 0)) ?? UUID()
        let ts = Date(timeIntervalSince1970: sqlite3_column_double(stmt, 1))
        let ips = colOptText(stmt, 7)?.split(separator: ",").map(String.init) ?? []
        let cnames = colOptText(stmt, 8)?.split(separator: ",").map(String.init)
        let minTTL: UInt32? = sqlite3_column_type(stmt, 9) != SQLITE_NULL
            ? UInt32(max(0, sqlite3_column_int64(stmt, 9)))
            : nil
        let queryBytes: Int? = sqlite3_column_type(stmt, 11) != SQLITE_NULL ? Int(sqlite3_column_int(stmt, 11)) : nil
        let responseBytes: Int? = sqlite3_column_type(stmt, 12) != SQLITE_NULL ? Int(sqlite3_column_int(stmt, 12)) : nil
        let entropy: Double? = sqlite3_column_type(stmt, 13) != SQLITE_NULL ? sqlite3_column_double(stmt, 13) : nil
        let maxLabel: Int? = sqlite3_column_type(stmt, 14) != SQLITE_NULL ? Int(sqlite3_column_int(stmt, 14)) : nil
        let labelCount: Int? = sqlite3_column_type(stmt, 15) != SQLITE_NULL ? Int(sqlite3_column_int(stmt, 15)) : nil

        var proc: ProcessIdentity?
        if let path = colOptText(stmt, 17) {
            let uid: UInt32? = sqlite3_column_type(stmt, 24) != SQLITE_NULL
                ? UInt32(max(0, sqlite3_column_int64(stmt, 24)))
                : nil
            proc = ProcessIdentity(
                pid: sqlite3_column_int(stmt, 16),
                path: path,
                name: colText(stmt, 18),
                bundleID: colOptText(stmt, 19),
                signingID: colOptText(stmt, 20),
                teamID: colOptText(stmt, 21),
                isPlatformBinary: sqlite3_column_int(stmt, 22) != 0,
                isAdHocSigned: sqlite3_column_int(stmt, 23) != 0,
                uid: uid
            )
        }

        return DNSLogEntry(
            id: id,
            timestamp: ts,
            domain: colText(stmt, 2),
            queryType: colText(stmt, 3),
            process: proc,
            action: colText(stmt, 4),
            rcode: colOptText(stmt, 5),
            upstream: colOptText(stmt, 6),
            resolvedIPs: ips,
            cnames: cnames,
            minTTL: minTTL,
            latencyMs: sqlite3_column_double(stmt, 10),
            queryBytes: queryBytes,
            responseBytes: responseBytes,
            subdomainEntropy: entropy,
            maxLabelLength: maxLabel,
            labelCount: labelCount
        )
    }
}
