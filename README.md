<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/logo-dark.svg">
    <img src="docs/images/logo-light.svg" alt="Snatch" width="480">
  </picture>
</h1>

macOS application firewall, encrypted DNS proxy, and WireGuard VPN built for AI agents.

Snatch filters outgoing connections per app and script inside a local Swift Network Extension, with a localhost-only MCP and SSE API. Any MCP client can inspect traffic, edit rules, or toggle DNS and VPN on demand. With [Pine](https://pine.pmnd.re), your agent wakes on live SSE events to automatically block malware, telemetry, and sketchy connections.

<p align="center">
  <img src="docs/images/panel.png" alt="The Snatch menu bar panel" width="380">
</p>

## Features

### Smart Guard Firewall

Default mode is `smart_guard`. Normal traffic never waits on an AI. Rules match in microseconds by app identity (code-signing ID, Apple Team ID, path/prefix) and destination (domain, wildcard, IP, CIDR, port, protocol). Even on raw-IP connections, Snatch peeks at TLS ClientHello SNI, HTTP `Host`, and process arguments (`KERN_PROCARGS2`) to identify domains and scripts.

| Tier | Matches | Action | Alert |
|---|---|---|---|
| **1. Instant** | Saved rules, Apple binaries, loopback/LAN (RFC1918), Tailscale (`100.64.0.0/10`), Snatch, Pine | Allow/deny in µs | None |
| **2. Allow & Log** | Signed apps & VPN extensions on standard ports | Allow; group `(app, base_domain)` | 45s `audit_digest` |
| **3. Pause & Ask** | Unsigned/ad-hoc binaries, shells/scripts (`bash`, `curl`, `python`, `node`, `osascript`), `/tmp` or `~/Downloads` binaries, raw IP on non-standard ports | Pause (25s TCP / 8s UDP) | Immediate `pending_batch` |

Bursts per app batch together, and Snatch fails open when no SSE client is connected (`sse_clients == 0`).

### Standalone Mode (`Ask Me`)

No Pine? Pick **Ask Me** (`ask_user`) from the menu bar. Same 3-tier filter, except tier-3 connections pop up in a floating Little Snitch-style alert (app, signing status, parent process, full command line, target host) with scope (`This Host`, `*.domain`, `Any Host`), duration (`Once`, `Until Quit`, `Forever`), and **Allow** / **Deny**.

<p align="center">
  <img src="docs/images/alert.png" alt="Snatch floating connection alert in Ask Me mode" width="410">
</p>

### Encrypted DNS & Blocklists

System-wide DoH (RFC 8484, defaults to Quad9 `9.9.9.9`) or DoT (`TLS:853`), sharing an in-memory IP→domain cache directly with the firewall.

**NextDNS:** Pick **NextDNS** in the menu bar and enter your profile ID, or paste its DoH address to keep a device name. Snatch remembers the profile when you switch resolvers; change it under **More → NextDNS Profile…**. Agents can use `snatch_set_dns_upstream` with `doh_url: https://dns.nextdns.io/<profile-id>`.

Lookup-time blocking runs in `O(labels)`: **HaGeZi Multi Light** and **HaGeZi Threat Intel** are on by default, with **OISD Small**, **HaGeZi Multi Pro**, and custom HTTPS domain/hosts/AdBlock lists one click away. Allowlists always override blocklists, and `.local` or split DNS (Tailscale MagicDNS `*.ts.net`) pass straight through.

### Built-In WireGuard VPN

Embedded `wireguard-go` (`NEPacketTunnelProvider`) inside the System Extension. No Homebrew, `wg-quick`, `sudo`, or Touch ID prompts on toggle (only macOS's one-time VPN permission prompt on first connect). Optional **Auto-Connect VPN on Launch** and **Launch at Login** (`SMAppService`).

- **Import:** Load any `.conf` or provider `.zip` (Mullvad, IVPN, ProtonVPN, self-hosted) via **WireGuard VPN → Import…** or `snatch_import_vpn_config`. Strips `DNS =` and shell hooks (`PreUp`/`PostUp`/`PreDown`/`PostDown`), writes sanitized profiles to `~/.config/snatch/vpn/` (`0600`), and never logs private keys, returns them over MCP, or saves them to `/Library/Preferences`.
- **Tailscale coexistence:** Sets `excludeLocalNetworks = true` on `NEPacketTunnelNetworkSettings` plus exclusions for `100.64.0.0/10`, `fd7a:115c:a1e0::/48`, and peer endpoints. Regular internet routes over WireGuard, LAN and Tailscale stay direct, and public DNS stays encrypted while `*.ts.net` routes to MagicDNS.

### Hide the Menu Bar Icon

Turn off **More → Show Menu Bar Icon**. Snatch keeps running, and opening it again from Applications or Spotlight brings the panel back. If the icon doesn't return when you turn it on, check that Snatch is allowed in **System Settings → Menu Bar**, then quit and reopen it.

### Tailscale

When Tailscale is installed, the panel shows its state and an **Exit Node** menu. The menu is disabled while WireGuard VPN is connected, because both claim the default route. Agents can read the state and exit node in `snatch_status`, but can't change them.

Split DNS domains set in the Tailscale admin console resolve through Tailscale instead of Snatch's public resolver. This doesn't apply while WireGuard VPN is connected, when macOS blocks Snatch from reaching Tailscale's resolver.

### Telemetry & Security Sweeps

Snatch streams flow events, `NEFilterReport` byte/duration stats, and DNS queries in batches from the extension's 8,192-entry staging buffers into a local SQLite WAL database at `~/.config/snatch/telemetry.db` (`0600`, 512 MiB cap, auto-pruned):

- **3-tier retention:** 30 days of granular connections and DNS lookups, 365 days of hourly traffic rollups, permanent `seen_pairs` novelty baselines, and `binary_sightings` hash-drift history.
- **Metadata only, never payloads:** Snatch doesn't MITM TLS or store request bodies. It extracts TLS ClientHello JA4 fingerprints, TLS version, ALPN, and ECH; query-stripped HTTP method, path, `Host`, and `User-Agent` (ignoring `Authorization` and `Cookie`); non-TLS protocol hints (`ssh`, `socks4/5`, `smtp`, `rdp`); DNS `rcode`, CNAME chains, TTL, and subdomain Shannon entropy; plus UID, full process ancestry (up to 8 hops), cached binary SHA-256 hashes, and secret-redacted command lines.
- **One-call security sweeps:** Agents call `snatch_security_sweep` to check firewall/DNS/VPN posture, live external listening sockets, top outbound talkers, and 10 threat detectors (`first_seen`, `exfiltration`, `beaconing`, `dns_tunneling`, `dns_bypass`, `binary_drift`, `suspicious_procs`, `port_scan`, `deny_bursts`, `inbound`), then drill into any process with `snatch_process_timeline`, `snatch_query_connections`, `snatch_query_dns`, and `snatch_baseline_lookup`.

## Install

Grab the Developer ID signed, Apple-notarized universal build (Apple Silicon + Intel, macOS 15+) from [Releases](https://github.com/pmndre/snatch/releases/latest):

1. Unzip and move `Snatch.app` to `/Applications` (macOS won't load a System Extension from `~/Downloads`).
2. Open Snatch → menu bar shield → **Install & Activate System Extension**.
3. Approve in **System Settings → General → Login Items & Extensions → Network Extensions**, then click **Allow** on both the Filter and DNS Proxy prompts.

**Build from source** (macOS 15+, Xcode, `xcodegen`, paid Apple Developer account with `content-filter-provider` + `dns-proxy`): set `DEVELOPMENT_TEAM` in [project.yml](project.yml) and `teamID` in [Shared/SharedConstants.swift](Shared/SharedConstants.swift), then run `make test`, `make run` (build, sign, install, launch), or `make release` (sign, notarize, universal zip).

## Connect an Agent or MCP Client

- **Pine:** Click **Copy Pine Info** in the menu bar and paste it into your Pine firewall agent ([PINE_AGENT_SETUP.md](PINE_AGENT_SETUP.md)). The agent won't read `~/.config/snatch/token` directly: it gives you `pbcopy < ~/.config/snatch/token` and opens Pine's native secret dialogs (`add_mcp_server`, `add_source`) so you paste (`⌘V`) yourself.
- **Other MCP clients** (Claude Desktop, Cursor, Claude Code, Codex): **More → Copy MCP Config** copies an `mcpServers` snippet using `/Applications/Snatch.app/Contents/Resources/snatch-mcp-stdio.py` (reads `~/.config/snatch/token` automatically). Streamable HTTP clients can hit `http://127.0.0.1:47717/mcp` with `Authorization: Bearer <token>`.

## Import Little Snitch 6 Rules

Imports allow/deny rules, `via` CLI rules, and DNS encryption exceptions (including Tailscale MagicDNS). Enable **Allow access via command-line interface** in **Little Snitch → Settings → Security**, run this, then turn it back off:

```bash
sudo littlesnitch export-model > /tmp/ls-model.json && python3 scripts/import-littlesnitch.py /tmp/ls-model.json && rm -f /tmp/ls-model.json
```

## Security

- **Anti-deadlock:** Immutable rules keep loopback, Snatch, `mDNSResponder`, `trustd`, and Pine's control plane open.
- **MCP guardrails:** Agents can't enable `allow_all` bypass, delete immutable rules, or add blanket `any_process + any_host` allows.
- **Kernel-verified XPC:** `NSXPCConnection.setCodeSigningRequirement` restricts Extension IPC to signed `Snatch.app`.
- **Localhost-only API:** Bound to `127.0.0.1:47717` with a random 256-bit bearer token (`0600`).

## MCP Tools (28)

All tools declare MCP `annotations` (`readOnlyHint`, `destructiveHint`, `idempotentHint`) for Pine's `approve: "tainted"` policy.

- **Read-only (core & live):** `snatch_status` (includes `telemetry_db` health and byte totals), `snatch_list_pending`, `snatch_list_rules` (filter by `process`/`host`/`action`), `snatch_active_connections` (live open flows with running byte counts), `snatch_listening_sockets` (live TCP LISTEN / bound UDP sockets with signing status), `snatch_inspect_process` (signature, Team ID, entitlements, SHA-256).
- **Read-only (telemetry & security sweeps):** `snatch_security_sweep` (posture + 10 anomaly detectors + top talkers + listeners), `snatch_anomalies`, `snatch_query_connections` (time range, bytes, JA4, raw-IP, suspicious, compact mode), `snatch_query_dns` (RCODE, entropy, label length, NXDOMAIN), `snatch_traffic_summary` (24h to 1y rollups), `snatch_process_timeline`, `snatch_baseline_lookup`, `snatch_telemetry_stats`, `snatch_recent_connections`, `snatch_recent_dns`.
- **Write:** `snatch_decide_flow` (`once`/`session`/`permanent`), `snatch_decide_batch` (bulk resolve; new rules immediately unblock matching flows), `snatch_add_rule` (optional TTL), `snatch_remove_rule` (non-immutable by UUID), `snatch_dns_block` (`exact`/`*.wildcard`; unblock overrides lists), `snatch_dns_subscriptions`, `snatch_set_dns_upstream` (`doh`/`dot`/`system`), `snatch_set_mode` (`smart_guard`/`ask_user`/`ask_pine`/`silent_deny`; bypass is UI-only), `snatch_reload_rules`, `snatch_import_vpn_config`, `snatch_remove_vpn_config`, `snatch_set_vpn` (`{enabled, profile?}`).

## Architecture

`Snatch.app` (menu bar UI, persistent SQLite WAL telemetry DB at `~/.config/snatch/telemetry.db`, and localhost API on `127.0.0.1:47717`: `POST /mcp`, `GET /events` SSE for `pending_batch`/`audit_digest`/`flow_resolved`/`dns_blocked`/`mode_changed`/`vpn_changed`, `GET /health`; state in `~/.config/snatch/`) talks over Mach XPC and `NETunnelProviderSession` to one macOS Network System Extension (`dev.drcmda.snatch.network.systemextension`) running `NEFilterDataProvider` (with `NEFilterReport` byte accounting), `NEDNSProxyProvider`, `NEPacketTunnelProvider` (`wireguard-go`), and shared `ExtensionCore`.

- `SnatchApp/`: SwiftUI menu bar app, extension/VPN managers, rule store, HTTP/MCP/SSE server.
- `SnatchExtension/`: Network System Extension (`Filter`, `DNSProxy`, `PacketTunnel`, `ExtensionCore`).
- `WireGuardGo/`: Universal (`arm64` + `x86_64`) `wireguard-go` static library and C bridge.
- `Shared/`: Models, `TelemetryStore` (SQLite WAL + rollups + anomaly detectors), specificity-ranked `RuleEngine`, TLS/JA4/HTTP/DNS parsers, `WireGuardConfig`, `ProcessInspector` (`SecCode`, `libproc`, `KERN_PROCARGS2`, listening sockets), XPC protocol.
- `scripts/`: `build-wireguard-go.sh`, `snatch-mcp-stdio.py`, `import-littlesnitch.py`, `patch-mullvad-wg.py`.
- `Tests/`: `SnatchCoreTests` (rule specificity, JA4/HTTP/DNS parsers, SQLite telemetry & anomaly detectors, WireGuard config/redaction, Smart Guard, anti-deadlock, MCP guardrails).
