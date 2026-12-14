# Snatch Telemetry & Storage Study

Research on how Little Snitch and LuLu store and inspect network activity on macOS, where Snatch currently falls short, and what AI agents actually need to investigate threat vectors.

---

## 1. Where Snatch Stands Today

Snatch already collects richer per-flow context than most macOS firewalls. `ProcessInspector` resolves `audit_token_t` to path, signing ID, team ID, platform/ad-hoc flags, parent PID/path, responsible app, and command line (`KERN_PROCARGS2`). `FilterDataProvider` peeks up to 4 KB of outbound TCP streams (`PeekAccumulation.maxPeekBytes = 4096`) for TLS SNI and HTTP `Host`, and `DNSProxyProvider` intercepts system DNS traffic.

The bottleneck is storage and accounting:

| Area | Current Snatch implementation | Practical effect |
| --- | --- | --- |
| Connection history | `RingBuffer<ConnectionEvent>(capacity: 500)` in `ExtensionCore` (`SharedConstants.maxConnectionLogEntries = 500`) | In-memory only. At normal macOS traffic (50-200 flows/min), history covers **2 to 10 minutes**. A single browser load or `npm install` wipes the buffer in under 30 seconds. |
| DNS history | `RingBuffer<DNSLogEntry>(capacity: 500)` in `ExtensionCore` (`SharedConstants.maxDNSLogEntries = 500`) | In-memory only; wiped on extension restart or burst traffic. |
| Host-app persistence | None. `SnatchApp` caches a copy of the extension's 500-item snapshot on demand via `fetchSnapshotSync()`. | No cross-restart memory. The agent wakes up amnesiac after every reboot or burst. |
| Byte counts & flow lifecycle | Not collected. `FilterDataProvider` returns plain `.allow()` verdicts (`shouldReport = false`, `statisticsReportFrequency = .none`) and doesn't override `handle(_ report: NEFilterReport)`. | A 64-byte keepalive and a 2 GB exfiltration look identical. No flow duration, no active-connection table. |
| Peeked protocol metadata | `TLSSNIParser` and `HTTPHostParser` extract only the hostname and discard the rest of the 4 KB peek buffer. | No TLS version, ALPN, JA4 fingerprint, HTTP method/path/User-Agent, or non-TLS protocol banner. |
| Direction coverage | `handleNewFlow` immediately allows `direction != .outbound` without logging. | Blind to inbound/listening connections (reverse shells, local services exposed on LAN). |
| Agent query surface | `snatch_recent_connections` and `snatch_recent_dns` take `limit <= 500`, substring filters, and exact `action`. | No time ranges, no aggregation, no byte-volume filter, no first-seen baseline, no DNS-to-flow correlation. |

---

## 2. How Little Snitch and LuLu Do It

macOS personal firewalls sit at opposite ends of a clear design spectrum.

### Little Snitch (v6 / v7)

Little Snitch treats traffic history as a persistent, queryable time-series database owned by its background daemon rather than the UI app:

- **Storage format:** Encrypted local files under `/Library/Application Support/Objective Development/Little Snitch/` (`configuration6.xpl` for rules/settings, append-only replication logs like `Connections.replog` / `DNSCache.replog`, and an encrypted `TrafficLog` database). Encryption uses a key stored in the macOS System Keychain (`Little Snitch Encryption Key`), so other local users can't read browsing or traffic history.
- **Retention & volume:** Collects up to **1 full year (365 days)** of traffic history continuously in the background, even when Network Monitor is closed. It's bounded by a configurable cap of **50,000 distinct connections** by default (adjustable up to **200,000** in Settings); if the cap is hit, the oldest time window shrinks below 1 year so memory and disk stay bounded.
- **Multi-resolution downsampling:** Rather than keeping raw per-second rows for a year, Little Snitch tiers resolution by age: **1-second resolution** for recent traffic, progressively coarser intervals over days and weeks, and **1-hour resolution** for data older than 30 days.
- **What it records (metadata + counters, not payloads):** Exposed directly via `littlesnitch log-traffic --begin-date ... --end-date ...` (CSV) and the Network Monitor Inspector:
  - Interval start date, direction (`in`/`out`), UID
  - Connecting executable, responsible/parent app executable, code signature / Code ID
  - Remote IP, resolved/peeked hostname, protocol number, port
  - `connectCount`, `denyCount`, `byteCountIn`, `byteCountOut`
  - Geolocation and ASN/owner via a local offline IP database (so lookups never leak visited IPs)
- **Little Snitch 7 additions:** Added a timestamped **Connection Log** (individual allow/deny/transfer events, coarsening to hourly precision after 30 days) and a **DNS Encryption Dashboard & Log** (2-minute live resolver metrics plus a scrollable per-lookup log with resolver, protocol, latency delta, status, and errors).
- **Inspection depth:** Little Snitch **doesn't MITM or decrypt TLS**. To determine hostnames, it combines (1) `NEFilterFlow.remoteHostname`, (2) per-process DNS sniffing, and (3) delaying the first outbound packet to inspect unencrypted protocol headers (TLS SNI, plaintext HTTP `Host`).
- **Payload contents:** Never stored in standing history. Full traffic capture is strictly **on-demand and scoped to one executable** via `sudo littlesnitch capture-traffic [-p/--pcap] <process>`, which wraps socket payloads in synthetic Ethernet/IP/TCP/UDP headers for Wireshark.

### LuLu (Objective-See, v3 / v4)

LuLu takes the opposite, minimalist approach: a stateless point-in-time allow/block gate.

- **Storage format:** No traffic history database at all. Only rules are persisted (`/Library/Objective-See/LuLu/rules.plist`). Inside `FilterDataProvider.m`, an in-memory `NSCache` (limit: 2,048 entries) caches process/flow lookups rather than historical logs.
- **Retention & volume:** Zero built-in history. As of v4.5.4, LuLu writes **blocked** connection events to macOS's unified log (`os_log`, subsystem `com.objective-see.lulu`), which rotates under Apple's system log policy. Live active sockets are delegated to Objective-See's separate companion app, **Netiquette** (live snapshot only, no history).
- **Inspection depth:** Flow-open metadata only. Every verdict sets `shouldReport = NO`, `statisticsReportFrequency = none`, and `peekOutboundBytes = 0`. No byte counts, no TLS SNI or HTTP header peeking, no DNS proxy, and no payload capture.

### Side-by-Side Comparison

| Dimension | LuLu (v4) | Little Snitch (v6 / v7) | Snatch (current) |
| --- | --- | --- | --- |
| Persistence | None (`os_log` for blocks only) | Encrypted local DB + logs on disk | None (in-memory ring buffer) |
| Retention window | Live snapshot only (Netiquette) | Up to 1 year (50k-200k distinct conns, tiered rollups) | ~2-10 minutes (500 conns / 500 DNS) |
| Byte / duration counters | No | Yes (`byteCountIn/Out`, `connectCount`, `denyCount`) | No |
| Header / handshake peek | None | DNS sniff + TLS SNI + HTTP `Host` | DNS proxy + TLS SNI + HTTP `Host` |
| TLS decryption / MITM | No | No | No |
| Payload capture | None | On-demand per-process PCAP (`capture-traffic`) | None |
| DNS logging | None | Live dashboard + lookup log (LS 7) | 500-entry volatile ring buffer |
| Process ancestry / argv | Path, PID, signing, parent | Path, responsible app, UID, Code ID | Path, PID, parent, responsible, signing, team, argv |

---

## 3. Depth: Headers vs. Contents

Why doesn't any mainstream macOS firewall or EDR store full packet payloads continuously? Three practical reasons apply directly to Snatch:

1. **90-95%+ of traffic is encrypted (TLS 1.2/1.3, QUIC, SSH, WireGuard).** Without installing a local root CA and MITMing TLS, bytes after the TLS ClientHello are opaque ciphertext anyway. And local MITM breaks certificate pinning, Apple system services, banking apps, and mTLS while turning the firewall itself into a high-value attack surface.
2. **Volume explodes.** A busy workstation moves 1-20 GB/day. Recording full bodies saturates disk I/O and fills storage fast.
3. **Secret and prompt-injection hazard.** Plaintext HTTP headers (`Authorization`, `Cookie`), request bodies, and decrypted streams hold API keys, session tokens, passwords, and untrusted remote content. Storing raw payloads in a database an LLM agent queries risks both leaking secrets into model context and exposing the agent to indirect prompt injection from network traffic.

The proven sweet spot (Little Snitch plus the Zeek/EDR metadata model) is **rich metadata + flow accounting + handshake/header fingerprinting**, paired with optional **short, explicit, on-demand capture** when investigating a specific process.

### What to Capture Always-On

1. **Flow accounting via `NEFilterReport` (biggest single gap in Snatch):**
   Setting `verdict.shouldReport = true` and `verdict.statisticsReportFrequency = .low` (or `.medium`) on allowed flows makes macOS call `FilterDataProvider.handle(_ report: NEFilterReport)` with `.started`, periodic `.statistics`, and `.flowClosed` events carrying `bytesOutboundCount` and `bytesInboundCount`. This costs almost zero CPU (no payload copying) and immediately gives Snatch upload/download totals, flow duration, transfer ratios, and a live active-connections table.
2. **Handshake & header metadata extracted from the existing 4 KB peek:**
   - **TLS ClientHello (already in memory):** SNI, TLS version, ALPN list (`h2`, `http/1.1`), cipher suite count, ECH extension presence, and a **JA4 client fingerprint**. JA4 is compact (~36 chars) and catches malware or custom Go/Python stacks masquerading under a benign process name or talking to an unusual server.
   - **Plaintext HTTP (when present):** Method (`GET`, `POST`, `PUT`), path **without query string** (to avoid storing tokens in URLs), `Host`, `User-Agent`, and `Content-Length`. Explicitly strip/ignore `Authorization`, `Cookie`, and request bodies.
   - **Other protocols:** Lightweight protocol tag plus a short ASCII banner if present (e.g., `ssh:SSH-2.0-OpenSSH_9.8`, `smtp`, `socks5`, `unknown_binary`), never arbitrary binary payload dumps.
3. **Richer DNS telemetry (already proxied by `DNSProxyProvider`):**
   - Already captured: `domain`, `queryType`, `process`, `action`, `upstream`, `resolvedIPs`, `latencyMs`.
   - Add: DNS `rcode` (`NOERROR`, `NXDOMAIN`, `SERVFAIL`, `REFUSED`), CNAME chain, minimum answer TTL, query/response byte size, plus **subdomain label count, max label length, and Shannon entropy** (computed once at ingest in microseconds so DNS tunneling and DGA are immediately queryable).
4. **Process & execution context:**
   - Already captured: `pid`, `path`, `signingID`, `teamID`, `bundleID`, `isPlatformBinary`, `isAdHocSigned`, `parentPID/Path/Name`, `responsiblePath`, `commandLine`.
   - Add: **UID**, **full process ancestry chain** (walk `ppid` up to `launchd`, capped at 8 hops, e.g., `Terminal -> zsh -> npm -> node -> sh -> curl`), and **cached binary SHA-256 / CDHash** (keyed by `(inode, mtime, size)` so each binary is hashed once). Redact obvious secret flags in `commandLine` (`--token`, `Bearer `, `Authorization:`, `*_KEY=`).
5. **Network & correlation metadata:**
   - Direction (`outbound`, and optionally `inbound` accept/connect events), local port, interface/VPN flag (routed via WireGuard `utun` vs direct), and **DNS-correlation status** (`matched_dns`, `cached_dns`, `no_dns_raw_ip`), which exposes apps bypassing encrypted DNS via hardcoded IPs or private DoH.

---

## 4. What AI Agents Need to Assess Threat Vectors

A 500-entry ring buffer fails almost every real threat-hunting question an agent has to answer. Here is how specific macOS threat vectors map to telemetry and agent queries:

| Threat vector | Signals an agent needs | Why the 500-entry buffer fails |
| --- | --- | --- |
| **Data exfiltration** | `bytes_out`, `bytes_out / bytes_in` ratio, flow duration, historical baseline per `(process, domain)` over 7-30 days | Zero byte counts today; a 500 MB upload looks identical to a health check. |
| **C2 beaconing** | Timestamped flow series for a `(process, host)` over 6-72 hours; inter-arrival interval mean & jitter (coefficient of variation) | 500 entries covers minutes; a 5-minute or 15-minute beacon never shows more than 1-2 hits. |
| **DNS tunneling / DGA** | `NXDOMAIN` rate per process, high-entropy/long subdomains, `TXT`/`NULL`/`CNAME` bursts, DNS bytes vs normal baseline | Bursts evict prior context; `rcode`, entropy, and packet sizes aren't stored. |
| **DNS bypass / hardcoded DoH** | Connections with `hostname_source == nil` (raw IP) or traffic to known DoH resolvers on `:443` / `:853` without a preceding local DNS lookup | No DNS-to-connection correlation flag. |
| **Infostealers & supply-chain staging** (e.g., AMOS, malicious `npm`/`pip` postinstall) | Full process ancestry (`npm -> sh -> curl -> /tmp/bin`), binary hash changes, first-seen external destination, outbound POST/upload to Telegram/Discord/raw IPs | Only immediate parent is stored; no "first-seen" baseline; short-lived child processes vanish from memory before review. |
| **Compromised signed app / LOLBins** | First-seen registrable domain for a known `signing_id`, JA4 change for the same binary, unexpected port/protocol, off-hours activity spikes | Without a 30-day per-app baseline, every domain looks equally novel. |
| **Reconnaissance / blocked bursts** | High `deny_count` over minutes/hours, distinct remote ports/IPs touched by one PID (LAN or external port scan), failover across backup C2 IPs | Repeated blocks flood and erase the 500-entry ring buffer itself. |

### Agent-Facing Query Design (Don't Dump Raw Rows)

Even with a million stored events, an agent can't load raw dumps into its context window. What should Snatch's MCP server expose instead? **Server-side filtered, aggregated, and anomaly-oriented tools** backed by SQLite indexes:

1. **`snatch_query_connections`:** Time range (`since`, `until`), filters (`process`, `signing_id`, `team_id`, `host`, `domain`, `ip`, `port`, `proto`, `action`, `reason`, `min_bytes_out`, `raw_ip_only`, `suspicious_only`), sort (`timestamp`, `bytes_out`, `bytes_in`, `duration`), pagination (`limit`, `offset`), and compact projection mode.
2. **`snatch_query_dns`:** Time range, filters (`domain`, `process`, `qtype`, `rcode`, `action`, `min_entropy`, `nxdomain_only`), pagination.
3. **`snatch_traffic_summary`:** SQL rollups grouped by `process`, `domain`, `ip`, `port`, or `hour`/`day`: total connects, denies, `bytes_out`, `bytes_in`, unique hosts, first/last seen. Lets an agent inspect the entire last 24h or 30d in one ~2 KB response.
4. **`snatch_anomalies` (or `snatch_baseline_check`):** One-call threat triage returning:
   - **First-seen pairs:** `(process, registrable_domain)` seen in the last window that never appeared before
   - **Exfiltration outliers:** high `bytes_out` or high `bytes_out / bytes_in` ratio relative to that process's 30-day norm
   - **Beaconing candidates:** `(process, host)` pairs with >= N connections over a window and low inter-arrival variance
   - **DNS anomalies:** top `NXDOMAIN` processes, high-entropy subdomains, DNS-bypass (raw IP) connections
   - **Signing / hash drift:** same path whose `sha256` or `signing_id` changed since prior sightings
5. **`snatch_process_timeline`:** Correlated chronological view for a single `pid` or `process` over a time window, interleaving DNS lookups, outbound/inbound flows (with bytes & duration), and parent/child processes.
6. **`snatch_active_connections`:** Live currently open flows with running byte counts and durations (the Netiquette / Little Snitch active view).
7. *(Optional, later phase)* **`snatch_capture_start` / `snatch_capture_stop`:** On-demand, strictly bounded per-process metadata/PCAP capture (e.g., max 60 seconds or 10 MB, written to a user-local file, never auto-dumped raw into LLM context).

---

## 5. Recommended Storage Architecture for Snatch

### Engine: Built-in SQLite 3 (WAL Mode)

macOS ships `libsqlite3` (`import SQLite3`), so Snatch needs **zero external dependencies** and stays compatible with its current `project.yml` setup. With `PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;`, batched writes easily handle 10,000+ inserts/sec while concurrent MCP reads never block writers.

### Three-Tier Retention Model (Little Snitch + EDR Hybrid)

Normalize repeated strings into dimension tables (`processes`, `hosts`) so each event row stores integer foreign keys instead of repeating full `ProcessIdentity` JSON blobs:

| Tier | Table(s) | Granularity | Retention | Estimated size (busy Mac) |
| --- | --- | --- | --- | --- |
| **Live / In-flight** | In-memory map in `FilterDataProvider` + staging ring buffer (8,192-16,384 events) | Active sockets + buffered batch awaiting flush | Seconds / until flow closes | ~5-15 MB RAM |
| **Hot (Forensic events)** | `flows`, `dns_queries` | Individual connections (`bytes_out`, `bytes_in`, `duration_ms`, `ja4`, `http_method`, `http_path`, `dns_correlated`, `ancestry`) and individual DNS queries (`rcode`, `entropy`, `ttl`) | **14-30 days** (or hard disk cap, e.g. 500 MB) | ~120-300 MB (at ~50k flows + ~100k DNS/day, ~150 B/row normalized) |
| **Warm (Time-series rollups)** | `traffic_hourly`, `dns_hourly` | Hourly buckets per `(hour, process_key, registrable_domain, port, proto, action)` with `connect_count`, `deny_count`, `bytes_out`, `bytes_in` | **365 days** (Little Snitch parity) | ~15-40 MB/year |
| **Long-term (Baselines)** | `seen_pairs`, `binary_sightings` | Permanent `first_seen`, `last_seen`, lifetime counters, `ports_seen`, observed `sha256` / `signing_id` / `ja4` per process | **Indefinite** (capped at ~200k rows, LRU) | ~5-10 MB |

Total disk budget: **~200-400 MB** (configurable cap with background pruning + `PRAGMA incremental_vacuum`), replacing a volatile 500-row buffer with 14-30 days of full forensic events plus 1 year of hourly history and permanent novelty baselines.

### Process Boundary: Extension Staging Buffer vs. DB Writer

There are two clean deployment options for who owns the SQLite file:

- **Option A: `SnatchApp` owns `~/.config/snatch/telemetry.db` (mode `0600`), Extension keeps a staging ring buffer (recommended first step).**
  - Keeps `SnatchNetworkExtension` lean and lock-free on the packet hot path. Enlarge its in-memory staging ring buffer from 500 to **8,192-16,384 events** (as a disconnect/burst cushion) and stream batched telemetry deltas (new flows, `NEFilterReport` close/stats updates, DNS queries) to `SnatchApp` over XPC every 1-2 seconds or every 100 events.
  - `SnatchApp` flushes each batch in one SQLite transaction and serves all MCP queries locally with zero XPC roundtrips and zero root-vs-user WAL `-shm` permission issues.
  - Tradeoff: if `Snatch.app` is quit for a long stretch while the extension stays running, only the extension's staging buffer survives. (In practice, `Snatch.app` already runs at login and hosts the MCP/SSE server.)
- **Option B: Extension owns `/Library/Application Support/Snatch/telemetry.db` (root-only, Little Snitch daemon model).**
  - Guarantees 24/7 recording even when `Snatch.app` isn't running or before user login.
  - Tradeoff: adds SQLite I/O and pruning inside the Network System Extension, and requires `SnatchApp` to proxy SQL queries over XPC (since non-root readers can't safely share a root-owned SQLite WAL `-shm` file).

Option A delivers 95% of the value with much lower operational risk in the System Extension. Because the SQLite schema and query layer can live in `Shared/`, moving the writer into the extension later requires almost no rewrite.

---

## 6. Suggested Implementation Phases

1. **Phase 1: Flow Accounting & Streaming Pipeline**
   - Enable `shouldReport = true` + `statisticsReportFrequency = .low` on allowed verdicts in `FilterDataProvider` and implement `handle(_ report: NEFilterReport)` to track live flows, `bytes_out`, `bytes_in`, and `duration_ms`.
   - Enlarge the extension staging ring buffer (`8192` flows / `8192` DNS) and batch-stream all connection, flow-close, and DNS events over XPC to `SnatchApp` (replacing `fetchSnapshotSync()`).
2. **Phase 2: SQLite Telemetry Store (`Shared/TelemetryStore.swift`)**
   - Implement the WAL-mode SQLite schema (`processes`, `flows`, `dns_queries`, `traffic_hourly`, `seen_pairs`, `binary_sightings`) with automatic rollups, retention pruning, and size cap.
3. **Phase 3: Deeper Metadata Extraction (Zero Payload Storage)**
   - Extract TLS JA4 / version / ALPN, redacted HTTP method/path/UA, DNS `rcode`/TTL/entropy/CNAME, full process ancestry chain, and cached binary SHA-256.
   - Optionally log inbound socket events (`direction == .inbound`).
4. **Phase 4: Agent Threat-Hunting MCP Tools**
   - Add `snatch_query_connections`, `snatch_query_dns`, `snatch_traffic_summary`, `snatch_anomalies`, `snatch_process_timeline`, and `snatch_active_connections` (keeping `snatch_recent_*` as backwards-compatible wrappers).
   - Update `PINE_AGENT_SETUP.md` instructions so the `snatch` agent uses baseline and anomaly queries when evaluating `pending_batch` and `audit_digest` events.
