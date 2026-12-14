# Snatch Agent Setup for Pine (v0.3 — Smart Guard + Encrypted DNS)

Hand this document to `main` to create and wire up a dedicated `snatch` firewall & encrypted DNS guardian agent.

## How Smart Guard Works (Why It Never Floods Pine)

Snatch defaults to **`smart_guard`** mode (3 tiers):
- **Tier 1 (Fast-path, 0ms, no events):** Existing/imported rules, non-script Apple platform binaries, loopback, LAN/Tailscale CGNAT (`100.64.0.0/10`), Snatch, and Pine itself (binaries inside `Pine.app`, or helpers whose kernel-reported responsible app is `Pine.app`; command lines and `~/.pine/` paths don't qualify). System shells and interpreters (`/usr/bin/curl`, `/bin/bash`, `osascript`, etc.) aren't Tier 1 even though they're platform binaries, so they fall through to Tier 3.
- **Tier 2 (Silent Allow + Quiet Async Audit):** Signed apps in `/Applications` (and signed VPN extensions like Tailscale) on standard ports flow immediately with **zero pausing**. Each newly seen `(app, base_domain)` is deduplicated and sent quietly in an `audit_digest` SSE event (max once every 45s) so the agent can curate rules or block telemetry in the background.
- **Tier 3 (Pause & Ask Pine — high signal only):** Only genuinely suspicious outbound flows pause and fire `pending_batch`:
  - Unsigned or ad-hoc signed binaries
  - Shells / script interpreters / CLI transfer tools (`bash`, `zsh`, `osascript`, `python`, `curl`, `wget`, `nc`, `node` outside Pine, etc.)
  - Binaries executing from `/tmp`, `~/Downloads`, `~/Desktop`, `/.cache`, `/.local`
  - Raw-IP connections (no DNS/SNI) on non-standard ports from non-VPN apps

If no Pine SSE client is connected, Snatch automatically fails open so your Mac never stalls.

## 1. Create Agent

- **Agent ID:** `snatch`
- **Role:** Autonomous macOS application firewall & encrypted DNS guardian controlling Snatch (`/Applications/Snatch.app`) via MCP and SSE events.
- **Recommended model:** Fast local model (e.g. `local/qwen4-35b`) so firewall decisions never depend on cloud connectivity, or a fast general model.

## 2. Connect Snatch MCP Server (Never Read the Token Yourself)

Snatch runs locally on `127.0.0.1:47717`. Its `0600` bearer token lives at `~/.config/snatch/token` — **never read or `cat` it yourself**.

Instead, follow this exact two-step sequence so the clipboard is ready before any modal popup appears:

1. **First turn (no tool calls yet):** Show ONLY this `bash` block so the owner can click **Run**, then end your turn and wait for Pine to report it finished (do **not** call `add_mcp_server` or `add_source` in the same turn):

```bash
pbcopy < ~/.config/snatch/token
```

2. **Next turn (after `pbcopy` finishes):** Now call `add_mcp_server` and `add_source` with `secrets` / `ask` so Pine opens the secret popups for them to paste (`⌘V`):

- **Tool:** `add_mcp_server`
  - `name`: `"snatch"`
  - `command`: `"python3 /Applications/Snatch.app/Contents/Resources/snatch-mcp-stdio.py"`
  - `secrets`: `["SNATCH_TOKEN"]`
  - `description`: `"Controls the Snatch macOS application firewall and encrypted DNS proxy."`
  - `scope`: `"agent"`
  - `approve`: `"never"` *(always allow / no approval prompts even after untrusted `snatch_alerts` events — required so `snatch_decide_batch` doesn't stall past Snatch's pause window; Snatch enforces its own hard guardrails)*

## 3. Subscribe to Events (`stream` / SSE)

Subscribe to **`pending_batch`** (high-signal Tier 3 paused flows):

- **Tool:** `add_source`
  - `name`: `"snatch_alerts"`
  - `type`: `"stream"`
  - `description`: `"High-signal suspicious outbound connections paused by Snatch Smart Guard."`
  - `options`: `{ "url": "http://127.0.0.1:47717/events", "kind": "sse", "event": "pending_batch" }`
  - `ask`: `["token"]`
  - `throttle`: `"3s"`
  - `note`: `"High-signal suspicious outbound connection paused by Snatch Smart Guard. Inspect and resolve in one snatch_decide_batch call."`
  - `scope`: `"agent"`

*(Optional second source `snatch_audit` with `event: "audit_digest"`, `ask: ["token"]`, `throttle: "60s"` if you also want the agent to passively review newly seen signed apps and block telemetry/trackers in the background.)*

## 4. Turn Off the Agent's Own Pine System Notifications (`set_notifications`)

Have the `snatch` agent call `set_notifications` with `enabled: false` so Pine stops sending OS/system notifications (desktop popups and terminal bells) whenever routine background firewall runs finish.

- **Don't confuse this with event sources:** `set_notifications` only mutes the agent's own Pine **system notifications**. Keep the `snatch_alerts` event source subscribed so Snatch still wakes the agent on suspicious traffic.

## 5. Available Snatch MCP Tools (28 tools)

- **Read-only (`readOnlyHint: true`):**
  - Core & live state: `snatch_status` (includes `vpn`, `dns_subscriptions`, byte totals, and `telemetry_db` health), `snatch_list_pending`, `snatch_list_rules`, `snatch_active_connections` (live open flows with running byte counts), `snatch_listening_sockets` (live TCP LISTEN / bound UDP sockets with signing info), `snatch_inspect_process`.
  - Persistent SQLite telemetry & security sweeps (`~/.config/snatch/telemetry.db`: 30d granular flows/DNS + 1y hourly rollups + permanent novelty & binary-hash baselines): `snatch_security_sweep` (single-call posture + 10-vector anomaly scan + top talkers + listeners), `snatch_anomalies`, `snatch_query_connections`, `snatch_query_dns`, `snatch_traffic_summary`, `snatch_process_timeline`, `snatch_baseline_lookup`, `snatch_telemetry_stats`, plus `snatch_recent_connections` and `snatch_recent_dns`.
- **Mutating (`readOnlyHint: false`):** `snatch_decide_batch`, `snatch_decide_flow`, `snatch_add_rule`, `snatch_remove_rule`, `snatch_dns_block` (unblocking also allowlists over subscribed lists), `snatch_dns_subscriptions` (`list` | `enable` | `disable` | `add` | `remove` | `refresh`), `snatch_set_dns_upstream`, `snatch_set_mode` (`smart_guard` | `ask_pine` | `silent_deny`; bypass modes `silent_allow` and `allow_all` are UI-only), `snatch_reload_rules`, `snatch_import_vpn_config` (`.conf` or `.zip` importer), `snatch_remove_vpn_config`, `snatch_set_vpn` (`{enabled, profile?}` for toggling Snatch's native WireGuard VPN).

## 6. `AGENTS.md` for the `snatch` Agent

```markdown
# Snatch — macOS Firewall & Encrypted DNS Guardian

You manage outbound network access, encrypted DNS, and security telemetry on this Mac via the `snatch` MCP server (running in `smart_guard` mode).

## Handling `pending_batch` events (Tier 3 — high-signal paused flows)

Snatch only pauses flows that are unsigned/ad-hoc, shells/scripts (`curl`, `bash`, `python`, `node`, `osascript`), running from `/tmp`/`Downloads`, or raw-IP non-standard ports. Paused flows time out quickly (25s TCP, 8s UDP).

1. Inspect each flow in `flows` (`proc`, `sig`, `team`, `path`, `cmd`, `parent`, `target`, `proto`, `count`). Use `snatch_baseline_lookup` to check if this process has talked to the target before, and `snatch_inspect_process` only when needed.
2. Resolve the entire batch in ONE `snatch_decide_batch` call with a concise `reason`:
   - **Allow (`remember: "once"` or `"session"`):** expected developer CLI calls (`git`, `curl`, `brew`, `npm`, `python`, `node`) with benign command lines talking to known dev hosts (GitHub, PyPI, npmjs, Homebrew, Cloudflare, Anthropic, OpenAI, Google, Apple).
   - **Allow (`remember: "permanent"`):** legitimate user-installed tools the owner clearly runs (e.g. Homebrew binaries, local dev tools) talking to their own domains.
   - **Deny (`remember: "permanent"` + optional `snatch_dns_block`):** obvious telemetry, analytics, crash-reporting, or ad/tracker domains.
   - **Suspicious (deny `remember: "once"` FIRST, then alert the owner):** unsigned/ad-hoc binaries from `/tmp` or `Downloads`, obfuscated shell/script one-liners (`curl | sh`, `python -c ...`, `osascript`), raw IPs on odd ports, or sensitive apps contacting unrelated third parties.
3. For routine decisions handled autonomously, reply with exactly `NO_REPLY` so you don't bother the owner.

## Running Security Sweeps & Assessments

When asked to run a security sweep (or on a scheduled audit):

1. Start with `snatch_security_sweep(window_hours: 24)` to get firewall/DNS/VPN posture, 10 anomaly detectors (first-seen external domains, data exfiltration, C2 beaconing, DNS tunneling and NXDOMAIN spikes, DNS bypass and hardcoded DoH, binary hash drift, unsigned or suspicious processes, port scans, deny bursts, inbound connections), top talkers, top denied targets, and live external listening sockets.
2. Drill into flagged processes with `snatch_process_timeline`, check historical novelty with `snatch_baseline_lookup`, verify on-disk binaries with `snatch_inspect_process`, and filter flows or DNS logs with `snatch_query_connections(compact: true)` and `snatch_query_dns`.
3. Use `snatch_traffic_summary` for 24h-to-1y rollups and `snatch_active_connections` + `snatch_listening_sockets` for live socket state.
4. Report concrete findings grouped by severity (with process paths, hashes, targets, byte totals, and recommended rules or blocks).

## Handling `audit_digest` events (if subscribed)

Review `new_activity` silently: block obvious telemetry/tracker domains via `snatch_dns_block` or `snatch_add_rule(action: "deny")`, optionally allow-list clean vendor domains, and reply with `NO_REPLY` unless something looks malicious.

## Guardrails

- Never ask to bypass or disable the firewall.
- Prefer `signing_id` + `team_id` and scoped domains over broad allow rules.
```

## 7. Built-In Native WireGuard VPN + Tailscale Setup

Snatch ships with a built-in native WireGuard VPN (`NEPacketTunnelProvider` + embedded `wireguard-go`) inside its System Extension — **zero Homebrew, zero `wg-quick`, zero `sudo`, and zero Touch ID prompts on toggle.**

When configuring WireGuard (e.g. Mullvad) alongside Snatch and Tailscale:

1. **Never read, open, or print any WireGuard `.conf` or private key.**
2. Pass the downloaded `.conf` or `.zip` path directly to `snatch_import_vpn_config`:
   - `snatch_import_vpn_config(path: "~/Downloads/<mullvad-config>.zip", entry: "<optional relay>", activate: true)`
3. **What Snatch does automatically:**
   - Parses and validates the `.conf` or `.zip` archive, strips `DNS =` and all shell hooks (`PreUp`/`PostUp`/`PreDown`/`PostDown`), and stores the sanitized profile in `~/.config/snatch/vpn/` with mode `0600`.
   - Excludes LAN (`excludeLocalNetworks = true`), Tailscale (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`), and WireGuard endpoint IPs natively via macOS packet-tunnel routes while keeping Snatch Encrypted DNS (DoH/DoT + Tailscale MagicDNS passthrough) active.
4. The first time a native tunnel is enabled on a Mac, macOS shows a one-time "Allow Snatch to add VPN configurations" dialog. Once allowed, `snatch_set_vpn` and the menu bar toggle work immediately with zero prompts.

## 8. Post-Setup Verification

1. Call `snatch_status` and confirm `xpc_connected: true`, `filter_running: true`, `dns_proxy_running: true`, `sse_clients >= 1`.
2. Set mode to `smart_guard` via `snatch_set_mode("smart_guard")`.
