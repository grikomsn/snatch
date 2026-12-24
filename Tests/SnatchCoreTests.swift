import Foundation
import XCTest

final class SnatchCoreTests: XCTestCase {
    // MARK: - TLS SNI Parser

    func testTLSSNIExtraction() {
        let host = "api.anthropic.com"
        let hostBytes = Array(host.utf8)

        // Build server_name extension (0x0000)
        var sniExt = [UInt8]()
        let listLen = 1 + 2 + hostBytes.count
        let extLen = 2 + listLen
        sniExt += [0x00, 0x00] // ext type server_name
        sniExt += [UInt8(extLen >> 8), UInt8(extLen & 0xFF)]
        sniExt += [UInt8(listLen >> 8), UInt8(listLen & 0xFF)]
        sniExt += [0x00] // host_name type
        sniExt += [UInt8(hostBytes.count >> 8), UInt8(hostBytes.count & 0xFF)]
        sniExt += hostBytes

        // Build ClientHello body
        var body = [UInt8]()
        body += [0x03, 0x03] // TLS 1.2
        body += [UInt8](repeating: 0xAA, count: 32) // random
        body += [0x00] // session id len = 0
        body += [0x00, 0x02, 0x13, 0x01] // cipher suites
        body += [0x01, 0x00] // compression methods
        body += [UInt8(sniExt.count >> 8), UInt8(sniExt.count & 0xFF)]
        body += sniExt

        var handshake = [UInt8]()
        handshake += [0x01] // ClientHello
        handshake += [UInt8((body.count >> 16) & 0xFF), UInt8((body.count >> 8) & 0xFF), UInt8(body.count & 0xFF)]
        handshake += body

        var record = [UInt8]()
        record += [0x16, 0x03, 0x01]
        record += [UInt8((handshake.count >> 8) & 0xFF), UInt8(handshake.count & 0xFF)]
        record += handshake

        XCTAssertEqual(TLSSNIParser.extractSNI(from: Data(record)), "api.anthropic.com")
        XCTAssertNil(TLSSNIParser.extractSNI(from: Data([0x16, 0x03, 0x01])))
        XCTAssertNil(TLSSNIParser.extractSNI(from: Data("not tls".utf8)))
    }

    // MARK: - HTTP Host Header Parser

    func testHTTPHostExtraction() {
        let req = "GET /v1/models HTTP/1.1\r\nHost: API.Example.COM:8080\r\nUser-Agent: curl/8.0\r\n\r\n"
        XCTAssertEqual(HTTPHostParser.extractHost(from: Data(req.utf8)), "api.example.com")

        let ipv6Req = "POST /api HTTP/1.1\r\nHost: [2001:db8::1]:443\r\n\r\n"
        XCTAssertEqual(HTTPHostParser.extractHost(from: Data(ipv6Req.utf8)), "2001:db8::1")

        XCTAssertNil(HTTPHostParser.extractHost(from: Data("SSH-2.0-OpenSSH_9.0\r\n".utf8)))
    }

    // MARK: - DNS Wire Parser & Synthesizer

    func testDNSQuestionAndBlockSynthesis() {
        // Minimal DNS query for "telemetry.example.com" type A (1), class IN (1), TXID 0x1234
        let queryBytes: [UInt8] = [
            0x12, 0x34, // TXID
            0x01, 0x00, // RD=1
            0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // QDCOUNT=1
            9, 0x74, 0x65, 0x6c, 0x65, 0x6d, 0x65, 0x74, 0x72, 0x79, // "telemetry"
            7, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, // "example"
            3, 0x63, 0x6f, 0x6d, // "com"
            0x00, // root
            0x00, 0x01, // QTYPE = A
            0x00, 0x01  // QCLASS = IN
        ]
        let query = Data(queryBytes)

        let question = DNSWireParser.parseQuestion(from: query)
        XCTAssertEqual(question?.txID, 0x1234)
        XCTAssertEqual(question?.domain, "telemetry.example.com")
        XCTAssertEqual(question?.qtypeName, "A")

        let blocked = DNSWireParser.synthesizeBlockedResponse(for: query)
        XCTAssertNotNil(blocked)
        let respBytes = [UInt8](blocked!)
        XCTAssertEqual(respBytes[0], 0x12)
        XCTAssertEqual(respBytes[1], 0x34)
        XCTAssertEqual(respBytes[2] & 0x80, 0x80) // QR=1
        XCTAssertEqual(respBytes[3] & 0x0F, 0x03) // NXDOMAIN
    }

    func testDNSAnswerParsing() {
        // DNS response for "a.co" -> A 93.184.216.34 (TTL 300) using compression pointer 0xC0 0x0C
        let responseBytes: [UInt8] = [
            0xAB, 0xCD, // TXID
            0x81, 0x80, // Standard response
            0x00, 0x01, // QDCOUNT = 1
            0x00, 0x01, // ANCOUNT = 1
            0x00, 0x00, 0x00, 0x00,
            1, 0x61, 2, 0x63, 0x6f, 0x00, // "a.co" at offset 12
            0x00, 0x01, 0x00, 0x01, // QTYPE=A, QCLASS=IN
            // Answer RR:
            0xC0, 0x0C, // Pointer to offset 12 ("a.co")
            0x00, 0x01, // TYPE A
            0x00, 0x01, // CLASS IN
            0x00, 0x00, 0x01, 0x2C, // TTL 300
            0x00, 0x04, // RDLENGTH 4
            93, 184, 216, 34
        ]
        let answers = DNSWireParser.parseAnswerIPs(from: Data(responseBytes))
        XCTAssertEqual(answers.count, 1)
        XCTAssertEqual(answers.first?.domain, "a.co")
        XCTAssertEqual(answers.first?.ip, "93.184.216.34")
        XCTAssertEqual(answers.first?.ttl, 300)
    }

    // MARK: - RuleEngine & Guardrails

    func testRuleSpecificityAndDenyTieBreaker() {
        let proc = ProcessIdentity(
            pid: 42,
            path: "/usr/local/bin/mytool",
            name: "mytool",
            signingID: "com.example.mytool",
            teamID: "TEAM123456"
        )
        let allowWildcard = FirewallRule(
            action: .allow,
            process: ProcessMatcher(signingID: "com.example.mytool"),
            host: HostMatcher(domain: "*.example.com")
        )
        let denyExact = FirewallRule(
            action: .deny,
            process: ProcessMatcher(signingID: "com.example.mytool"),
            host: HostMatcher(domain: "telemetry.example.com")
        )

        let cfg = SnatchConfig(mode: .askPine, allowApplePlatformBinaries: false)

        let eval1 = RuleEngine.evaluate(
            process: proc,
            remoteIP: "1.2.3.4",
            remoteHostname: "api.example.com",
            remotePort: 443,
            networkProtocol: "tcp",
            rules: [allowWildcard, denyExact],
            config: cfg
        )
        XCTAssertEqual(eval1?.action, .allow)

        let eval2 = RuleEngine.evaluate(
            process: proc,
            remoteIP: "1.2.3.4",
            remoteHostname: "telemetry.example.com",
            remotePort: 443,
            networkProtocol: "tcp",
            rules: [allowWildcard, denyExact],
            config: cfg
        )
        XCTAssertEqual(eval2?.action, .deny)
    }

    func testCIDRAndLoopback() {
        XCTAssertTrue(RuleEngine.ipMatchesCIDR("10.42.1.9", cidr: "10.0.0.0/8"))
        XCTAssertFalse(RuleEngine.ipMatchesCIDR("11.0.0.1", cidr: "10.0.0.0/8"))
        XCTAssertTrue(RuleEngine.isLoopbackIP("127.0.0.1"))
        XCTAssertTrue(RuleEngine.isLoopbackIP("::1"))
        XCTAssertTrue(RuleEngine.isDomainBlocked("ads.tracker.net", blocklist: ["*.tracker.net"]))
        XCTAssertTrue(RuleEngine.isDomainBlocked("tracker.net", blocklist: ["*.tracker.net"]))
        XCTAssertFalse(RuleEngine.isDomainBlocked("nottracker.net", blocklist: ["*.tracker.net"]))
    }

    func testMCPGuardrails() throws {
        let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("snatch-test-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: tmpDir) }
        let store = RuleStore(directory: tmpDir)

        // 1. MCP cannot add global allow-all rule
        let globalAllow = FirewallRule(action: .allow, process: ProcessMatcher(), host: HostMatcher())
        XCTAssertThrowsError(try store.addRule(globalAllow, viaMCP: true)) { error in
            XCTAssertEqual(error as? GuardrailError, .wildcardAllowAllForbidden)
        }

        // 1b. `platformBinaryOnly: false` is not a constraint (matchesProcess ignores it),
        // so it must not smuggle a global allow-all past the guardrail.
        let sneakyAllow = FirewallRule(
            action: .allow,
            process: ProcessMatcher(platformBinaryOnly: false),
            host: HostMatcher()
        )
        XCTAssertTrue(sneakyAllow.process.isAnyProcess)
        XCTAssertThrowsError(try store.addRule(sneakyAllow, viaMCP: true)) { error in
            XCTAssertEqual(error as? GuardrailError, .wildcardAllowAllForbidden)
        }
        // ...while an explicit platform-binary-only scope is a real constraint.
        XCTAssertNoThrow(try RuleEngine.validateMCPRule(FirewallRule(
            action: .allow,
            process: ProcessMatcher(platformBinaryOnly: true),
            host: HostMatcher()
        )))

        // 2. MCP cannot switch to allow_all bypass
        XCTAssertThrowsError(try store.setMode(.allowAll, viaMCP: true)) { error in
            XCTAssertEqual(error as? GuardrailError, .mcpModeForbidden(.allowAll))
        }

        // 2b. silent_allow is bypass-equivalent and likewise UI-only via MCP;
        // silent_deny (incident lockdown) stays agent-switchable.
        XCTAssertThrowsError(try store.setMode(.silentAllow, viaMCP: true)) { error in
            XCTAssertEqual(error as? GuardrailError, .mcpModeForbidden(.silentAllow))
        }
        XCTAssertNoThrow(try store.setMode(.silentDeny, viaMCP: true))
        XCTAssertNoThrow(try store.setMode(.smartGuard, viaMCP: true))

        // 3. MCP cannot delete an immutable anti-deadlock rule
        let immutableID = RuleStore.defaultImmutableRules().first!.id
        XCTAssertThrowsError(try store.removeRule(id: immutableID, viaMCP: true)) { error in
            XCTAssertEqual(error as? GuardrailError, .immutableRuleProtected)
        }

        // 4. Scoped MCP rule succeeds
        let scoped = FirewallRule(
            action: .allow,
            process: ProcessMatcher(signingID: "com.example.cli"),
            host: HostMatcher(domain: "api.github.com", port: 443)
        )
        _ = try store.addRule(scoped, viaMCP: true)
        XCTAssertTrue(store.allRules().contains(where: { $0.id == scoped.id }))
    }

    // MARK: - MCP JSON-RPC Protocol

    func testMCPInitializeAndToolsList() throws {
        let handler = MCPHandler(delegate: nil)

        let initReq = Data(#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#.utf8)
        let initRespData = try XCTUnwrap(handler.handleJSONRPC(initReq))
        let initResp = try XCTUnwrap(JSONSerialization.jsonObject(with: initRespData) as? [String: Any])
        let initResult = try XCTUnwrap(initResp["result"] as? [String: Any])
        let serverInfo = try XCTUnwrap(initResult["serverInfo"] as? [String: Any])
        XCTAssertEqual(serverInfo["name"] as? String, "snatch")
        let instructions = try XCTUnwrap(initResult["instructions"] as? String)
        XCTAssertTrue(instructions.contains("snatch_import_vpn_config"))
        XCTAssertTrue(instructions.contains("import-littlesnitch.py"))

        let listReq = Data(#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#.utf8)
        let listRespData = try XCTUnwrap(handler.handleJSONRPC(listReq))
        let listResp = try XCTUnwrap(JSONSerialization.jsonObject(with: listRespData) as? [String: Any])
        let listResult = try XCTUnwrap(listResp["result"] as? [String: Any])
        let tools = try XCTUnwrap(listResult["tools"] as? [[String: Any]])
        XCTAssertEqual(tools.count, 28)
        let names = Set(tools.compactMap { $0["name"] as? String })
        XCTAssertTrue(names.contains("snatch_set_vpn"))
        XCTAssertTrue(names.contains("snatch_import_vpn_config"))
        XCTAssertTrue(names.contains("snatch_remove_vpn_config"))
        XCTAssertTrue(names.contains("snatch_dns_subscriptions"))
        XCTAssertTrue(names.contains("snatch_security_sweep"))
        XCTAssertTrue(names.contains("snatch_query_connections"))
        XCTAssertTrue(names.contains("snatch_query_dns"))
        XCTAssertTrue(names.contains("snatch_traffic_summary"))
        XCTAssertTrue(names.contains("snatch_anomalies"))
        XCTAssertTrue(names.contains("snatch_process_timeline"))
        XCTAssertTrue(names.contains("snatch_active_connections"))
        XCTAssertTrue(names.contains("snatch_listening_sockets"))
        XCTAssertTrue(names.contains("snatch_baseline_lookup"))
        XCTAssertTrue(names.contains("snatch_telemetry_stats"))

        // Notification returns nil (no JSON-RPC response)
        let notifReq = Data(#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.utf8)
        XCTAssertNil(handler.handleJSONRPC(notifReq))
    }

    func testSmartGuardRiskClassifier() {
        // 1. Signed Tailscale VPN extension -> Tier 2 (no pause)
        let tailscale = ProcessIdentity(
            pid: 100,
            path: "/Applications/Tailscale.app/Contents/PlugIns/IPNExtension.appex/Contents/MacOS/IPNExtension",
            name: "IPNExtension",
            signingID: "io.tailscale.ipn.macos.network-extension",
            teamID: "W5364U7YZB"
        )
        XCTAssertNil(RuleEngine.smartGuardSuspicionReason(process: tailscale, remoteIP: "198.51.100.1", remoteHostname: nil, remotePort: 41641))

        // 2. Signed app in /Applications on 443 -> Tier 2 (no pause)
        let whatsapp = ProcessIdentity(
            pid: 101,
            path: "/Applications/WhatsApp.app/Contents/MacOS/WhatsApp",
            name: "WhatsApp",
            signingID: "net.whatsapp.WhatsApp",
            teamID: "57T9237FN3"
        )
        XCTAssertNil(RuleEngine.smartGuardSuspicionReason(process: whatsapp, remoteIP: "157.240.1.1", remoteHostname: "g.whatsapp.net", remotePort: 443))

        // 3. Unsigned binary -> Tier 3 (pause & ask Pine)
        let unsignedBin = ProcessIdentity(
            pid: 102,
            path: "/usr/local/bin/sketchy",
            name: "sketchy",
            isAdHocSigned: true
        )
        XCTAssertEqual(
            RuleEngine.smartGuardSuspicionReason(process: unsignedBin, remoteIP: "203.0.113.5", remoteHostname: "c2.bad.test", remotePort: 443),
            "unsigned_or_adhoc"
        )

        // 4. Shell / curl script -> Tier 3 (pause & ask Pine)
        let curlProc = ProcessIdentity(
            pid: 103,
            path: "/usr/bin/curl",
            name: "curl",
            signingID: "com.apple.curl",
            isPlatformBinary: true
        )
        XCTAssertEqual(
            RuleEngine.smartGuardSuspicionReason(process: curlProc, remoteIP: "203.0.113.5", remoteHostname: "evil.test", remotePort: 443),
            "script_or_shell"
        )

        // 5. Binary in /tmp -> Tier 3 (pause & ask Pine)
        let tmpBin = ProcessIdentity(
            pid: 104,
            path: "/tmp/dropper",
            name: "dropper",
            signingID: "com.fake.dropper",
            teamID: "TEAM123456"
        )
        XCTAssertEqual(
            RuleEngine.smartGuardSuspicionReason(process: tmpBin, remoteIP: "203.0.113.5", remoteHostname: "example.com", remotePort: 443),
            "suspicious_path"
        )

        // 6. Private LAN / Tailscale CGNAT -> Tier 2 (never pauses)
        XCTAssertNil(RuleEngine.smartGuardSuspicionReason(process: tmpBin, remoteIP: "192.168.1.5", remoteHostname: nil, remotePort: 8080))
        XCTAssertNil(RuleEngine.smartGuardSuspicionReason(process: tmpBin, remoteIP: "100.80.1.2", remoteHostname: nil, remotePort: 22))
    }

    func testPineControlPlaneAntiDeadlock() {
        // Kernel-derived identity only: a binary inside Pine.app, or a helper whose
        // responsible process (sourceProcessAuditToken) is Pine.app.
        let pineHelper = ProcessIdentity(
            pid: 999,
            path: "/opt/homebrew/Cellar/node/26.7.0/bin/node",
            name: "node",
            responsiblePath: "/Applications/Pine.app/Contents/MacOS/Pine",
            commandLine: "/opt/homebrew/bin/node /Users/alice/dev/pine/bin/pine.js service"
        )
        let pineAppBinary = ProcessIdentity(
            pid: 998,
            path: "/Applications/Pine.app/Contents/MacOS/Pine",
            name: "Pine"
        )
        // argv is attacker-controlled: a pine.js-looking command line earns nothing.
        let argvSpoof = ProcessIdentity(
            pid: 997,
            path: "/tmp/evil",
            name: "evil",
            commandLine: "/tmp/evil /.pine/pine.js"
        )
        // ~/.pine/ is user-writable: living there earns nothing either.
        let dotPineBinary = ProcessIdentity(
            pid: 996,
            path: "/Users/alice/.pine/agent",
            name: "agent"
        )
        let randomNode = ProcessIdentity(
            pid: 1000,
            path: "/opt/homebrew/Cellar/node/26.7.0/bin/node",
            name: "node",
            commandLine: "node /tmp/unknown-script.js"
        )
        let cfg = SnatchConfig(mode: .askPine, allowApplePlatformBinaries: false)

        func evaluate(_ proc: ProcessIdentity) -> RuleEvaluationResult? {
            RuleEngine.evaluate(
                process: proc,
                remoteIP: "142.250.185.10",
                remoteHostname: "api.anthropic.com",
                remotePort: 443,
                networkProtocol: "tcp",
                rules: [],
                config: cfg
            )
        }

        XCTAssertEqual(evaluate(pineHelper)?.reason, "pine_control_plane")
        XCTAssertEqual(evaluate(pineAppBinary)?.reason, "pine_control_plane")
        XCTAssertNil(evaluate(argvSpoof))
        XCTAssertNil(evaluate(dotPineBinary))
        XCTAssertFalse(RuleEngine.isPineControlPlaneProcess(argvSpoof))
        XCTAssertFalse(RuleEngine.isPineControlPlaneProcess(randomNode))
    }

    func testAuthenticatedDynamicControlPlaneAntiDeadlock() {
        let devBundlePrefix = "/Users/dev/dev/pine/desktop/node_modules/.cache/pine-dev/Pine.app/"
        let active = ControlPlaneIdentity(
            pids: [4200],
            appPrefixes: [devBundlePrefix, "/Applications/Terminal.app/"] // non-Pine.app must be ignored
        )

        let devElectron = ProcessIdentity(
            pid: 4100,
            path: "\(devBundlePrefix)Contents/MacOS/Electron",
            name: "Electron",
            signingID: "dev.pine.desktop.dev",
            isAdHocSigned: true
        )
        let pineDaemon = ProcessIdentity(
            pid: 4200,
            path: "/opt/homebrew/bin/node",
            name: "node"
        )
        let acpChildByParent = ProcessIdentity(
            pid: 4255,
            path: "/Users/dev/.pine/acp/antigravity-acp/1.5.2/agy_acp_server.par",
            name: "agy_acp_server.par",
            signingID: "agy_acp_server",
            teamID: "EQHXZ8M8AV",
            parentPID: 4200
        )
        let acpGrandchildByResponsible = ProcessIdentity(
            pid: 4299,
            path: "/Users/dev/.pine/acp/claude-acp/helper",
            name: "helper",
            parentPID: 4255,
            responsiblePath: "\(devBundlePrefix)Contents/MacOS/Electron"
        )
        let unrelatedTerminal = ProcessIdentity(
            pid: 9001,
            path: "/Applications/Terminal.app/Contents/MacOS/Terminal",
            name: "Terminal"
        )
        let unrelatedEvil = ProcessIdentity(
            pid: 9002,
            path: "/tmp/evil",
            name: "evil",
            parentPID: 1
        )

        XCTAssertTrue(RuleEngine.isPineControlPlaneProcess(devElectron, activeControlPlane: active))
        XCTAssertTrue(RuleEngine.isPineControlPlaneProcess(pineDaemon, activeControlPlane: active))
        XCTAssertTrue(RuleEngine.isPineControlPlaneProcess(acpChildByParent, activeControlPlane: active))
        XCTAssertTrue(RuleEngine.isPineControlPlaneProcess(acpGrandchildByResponsible, activeControlPlane: active))
        // Without active authenticated session, dev Pine is not exempted.
        XCTAssertFalse(RuleEngine.isPineControlPlaneProcess(devElectron, activeControlPlane: nil))
        XCTAssertFalse(RuleEngine.isPineControlPlaneProcess(acpChildByParent, activeControlPlane: ControlPlaneIdentity()))
        // Non-Pine .app bundles and unrelated processes are never exempted.
        XCTAssertFalse(RuleEngine.isPineControlPlaneProcess(unrelatedTerminal, activeControlPlane: active))
        XCTAssertFalse(RuleEngine.isPineControlPlaneProcess(unrelatedEvil, activeControlPlane: active))

        // Bundle prefix helper only extracts enclosing Pine.app/ bundles.
        XCTAssertEqual(
            ProcessInspector.pineAppBundlePrefix(forPath: "\(devBundlePrefix)Contents/MacOS/Electron"),
            devBundlePrefix
        )
        XCTAssertNil(ProcessInspector.pineAppBundlePrefix(forPath: "/Applications/Terminal.app/Contents/MacOS/Terminal"))
        XCTAssertNil(ProcessInspector.pineAppBundlePrefix(forPath: "/tmp/not-a-pine.app/evil"))
    }

    func testAgentHealthCircuitBreakerOpensBacksOffAndRecovers() {
        var breaker = AgentHealthCircuitBreaker(
            failureThreshold: 2,
            baseCooldownSeconds: 60,
            maxCooldownSeconds: 180
        )
        let t0 = Date(timeIntervalSince1970: 1_000)

        XCTAssertFalse(breaker.isOpen(at: t0))
        // First timeout does not trip yet.
        XCTAssertFalse(breaker.recordTimeout(at: t0))
        XCTAssertFalse(breaker.isOpen(at: t0))

        // Second consecutive timeout trips for baseCooldown (60s).
        XCTAssertTrue(breaker.recordTimeout(at: t0.addingTimeInterval(5)))
        XCTAssertTrue(breaker.isOpen(at: t0.addingTimeInterval(10)))
        XCTAssertTrue(breaker.isOpen(at: t0.addingTimeInterval(64)))
        XCTAssertFalse(breaker.isOpen(at: t0.addingTimeInterval(66)))

        // A single failed probe after cooldown re-opens immediately with 2x backoff (120s).
        let tProbe1 = t0.addingTimeInterval(66)
        XCTAssertTrue(breaker.recordTimeout(at: tProbe1))
        XCTAssertTrue(breaker.isOpen(at: tProbe1.addingTimeInterval(119)))
        XCTAssertFalse(breaker.isOpen(at: tProbe1.addingTimeInterval(121)))

        // Next failed probe caps at maxCooldownSeconds (180s).
        let tProbe2 = tProbe1.addingTimeInterval(121)
        XCTAssertTrue(breaker.recordTimeout(at: tProbe2))
        XCTAssertTrue(breaker.isOpen(at: tProbe2.addingTimeInterval(179)))
        XCTAssertFalse(breaker.isOpen(at: tProbe2.addingTimeInterval(181)))

        // Any real agent decision closes the breaker immediately and resets backoff.
        breaker.recordAgentResponse()
        XCTAssertFalse(breaker.isOpen(at: tProbe2))
        XCTAssertEqual(breaker.tripCount, 0)
        XCTAssertEqual(breaker.consecutiveTimeouts, 0)
        // Requires full failureThreshold (2) again to trip.
        XCTAssertFalse(breaker.recordTimeout(at: tProbe2.addingTimeInterval(1)))
        XCTAssertTrue(breaker.recordTimeout(at: tProbe2.addingTimeInterval(2)))
    }

    func testSubscribedBlocklistIndexAndAllowlistPrecedence() {
        let sampleList = """
        # Comment line
        ! AdBlock comment
        @@||allowed.example.com^
        0.0.0.0 ads.doubleclick.net
        127.0.0.1 tracker.example.org # inline comment
        ||telemetry.vendor.io^
        *.metrics.foo.bar
        badware.test
        localhost
        myprinter.local
        """
        let index = DomainBlocklistIndex.fromUTF8Data(Data(sampleList.utf8))
        XCTAssertEqual(index.count, 5)

        // Exact & subdomain suffix matching (O(labels))
        XCTAssertTrue(index.contains("ads.doubleclick.net"))
        XCTAssertTrue(index.contains("sub.ads.doubleclick.net"))
        XCTAssertTrue(index.contains("telemetry.vendor.io"))
        XCTAssertTrue(index.contains("a.b.metrics.foo.bar"))
        XCTAssertTrue(index.contains("badware.test"))

        // No false partial-label suffix match
        XCTAssertFalse(index.contains("notbadware.test"))
        XCTAssertFalse(index.contains("example.org"))
        XCTAssertFalse(index.contains("localhost"))
        XCTAssertFalse(index.contains("myprinter.local"))

        // Allowlist overrides subscribed blocklists; manual blocklist still blocks
        XCTAssertEqual(
            RuleEngine.dnsBlockReason(
                domain: "sub.telemetry.vendor.io",
                manualBlocklist: [],
                allowlist: [],
                subscribedIndex: index
            ),
            "subscription_blocklist"
        )
        XCTAssertNil(
            RuleEngine.dnsBlockReason(
                domain: "sub.telemetry.vendor.io",
                manualBlocklist: [],
                allowlist: ["*.vendor.io"],
                subscribedIndex: index
            )
        )
        XCTAssertEqual(
            RuleEngine.dnsBlockReason(
                domain: "custom-tracker.example",
                manualBlocklist: ["*.custom-tracker.example"],
                allowlist: [],
                subscribedIndex: index
            ),
            "blocklist"
        )
    }

    // MARK: - Regression: platform-binary fast path must not swallow Smart Guard

    func testPlatformBinaryFastPathDoesNotAllowSystemScripts() {
        // Real signatures on macOS: /usr/bin/curl, /bin/bash, /usr/bin/osascript,
        // /usr/bin/python3 all report isPlatformBinary=true, teamID=nil.
        // evaluate() must return nil (caller applies Smart Guard pause/deny),
        // never an apple_platform_binary allow.
        let cfg = SnatchConfig(mode: .smartGuard) // allowApplePlatformBinaries defaults to true
        for (path, name, signingID) in [
            ("/usr/bin/curl", "curl", "com.apple.curl"),
            ("/bin/bash", "bash", "com.apple.bash"),
            ("/usr/bin/python3", "python3", "com.apple.dt.xcode_select.tool-shim-public"),
            ("/usr/bin/osascript", "osascript", "com.apple.osascript"),
        ] {
            let proc = ProcessIdentity(
                pid: 42, path: path, name: name,
                signingID: signingID, teamID: nil, isPlatformBinary: true
            )
            let eval = RuleEngine.evaluate(
                process: proc,
                remoteIP: "203.0.113.9",
                remoteHostname: "evil.example.com",
                remotePort: 443,
                networkProtocol: "tcp",
                rules: [],
                config: cfg
            )
            XCTAssertNil(eval, "\(name) must not take the apple_platform_binary fast path")
            XCTAssertEqual(
                RuleEngine.smartGuardSuspicionReason(
                    process: proc, remoteIP: "203.0.113.9",
                    remoteHostname: "evil.example.com", remotePort: 443
                ),
                "script_or_shell"
            )
        }

        // A routine platform binary still fast-paths — including UDP / non-standard-port
        // system daemons (APNs, FaceTime, iCloud, /sbin tools) so they never flood Pine.
        let benign = ProcessIdentity(
            pid: 43, path: "/System/Library/PrivateFrameworks/ApplePushService.framework/apsd", name: "apsd",
            signingID: "com.apple.apsd", teamID: nil, isPlatformBinary: true
        )
        let benignEval = RuleEngine.evaluate(
            process: benign,
            remoteIP: "17.57.144.1",
            remoteHostname: nil,
            remotePort: 16384,
            networkProtocol: "udp",
            rules: [],
            config: cfg
        )
        XCTAssertEqual(benignEval?.action, .allow)
        XCTAssertEqual(benignEval?.reason, "apple_platform_binary")

        // A platform binary copied into /tmp must not take the fast path.
        let staged = ProcessIdentity(
            pid: 44, path: "/tmp/staged-apple-bin", name: "staged-apple-bin",
            signingID: "com.apple.true", teamID: nil, isPlatformBinary: true
        )
        let stagedEval = RuleEngine.evaluate(
            process: staged,
            remoteIP: "203.0.113.9",
            remoteHostname: "evil.example.com",
            remotePort: 443,
            networkProtocol: "tcp",
            rules: [],
            config: cfg
        )
        XCTAssertNil(stagedEval, "Platform binary executed from /tmp must not take the fast path")
    }

    // MARK: - Regression: public-suffix-aware wildcard domains

    func testWildcardDomainNeverEmitsPublicSuffix() {
        XCTAssertEqual(RuleEngine.wildcardDomain(for: "api.anthropic.com"), "*.anthropic.com")
        XCTAssertEqual(RuleEngine.wildcardDomain(for: "a.b.c.d.example.com"), "*.example.com")
        XCTAssertEqual(RuleEngine.wildcardDomain(for: "example.com"), "*.example.com")
        // Was: "*.co.uk" / "*.github.io" — a permanent rule for an entire public suffix.
        XCTAssertEqual(RuleEngine.wildcardDomain(for: "api.example.co.uk"), "*.example.co.uk")
        XCTAssertEqual(RuleEngine.wildcardDomain(for: "example.co.uk"), "*.example.co.uk")
        XCTAssertEqual(RuleEngine.wildcardDomain(for: "foo.github.io"), "*.foo.github.io")
        XCTAssertEqual(RuleEngine.wildcardDomain(for: "github.io"), "github.io")
        XCTAssertEqual(RuleEngine.wildcardDomain(for: "co.uk"), "co.uk")
        // Three-label public suffix (s3.amazonaws.com) must never wildcard the suffix itself.
        XCTAssertEqual(RuleEngine.wildcardDomain(for: "s3.amazonaws.com"), "s3.amazonaws.com")
        XCTAssertEqual(RuleEngine.wildcardDomain(for: "mybucket.s3.amazonaws.com"), "*.mybucket.s3.amazonaws.com")
        XCTAssertEqual(RuleEngine.wildcardDomain(for: "sub.mybucket.s3.amazonaws.com"), "*.mybucket.s3.amazonaws.com")

        XCTAssertEqual(RuleEngine.registrableDomain(for: "edge.api.slack.com"), "slack.com")
        XCTAssertEqual(RuleEngine.registrableDomain(for: "edge.api.example.co.uk"), "example.co.uk")
        XCTAssertEqual(RuleEngine.registrableDomain(for: "foo.github.io"), "foo.github.io")
        XCTAssertEqual(RuleEngine.registrableDomain(for: "sub.mybucket.s3.amazonaws.com"), "mybucket.s3.amazonaws.com")
        XCTAssertEqual(RuleEngine.registrableDomain(for: "s3.amazonaws.com"), "s3.amazonaws.com")
    }

    // MARK: - Hardening regressions

    func testWeakTokenFileIsRejectedAndRegenerated() throws {
        // Acceptance predicate: exactly 64 hex chars, never all-zero.
        XCTAssertTrue(RuleStore.isAcceptableToken(String(repeating: "a1", count: 32)))
        XCTAssertFalse(RuleStore.isAcceptableToken(String(repeating: "a", count: 32)))
        XCTAssertFalse(RuleStore.isAcceptableToken(String(repeating: "0", count: 64)))
        XCTAssertFalse(RuleStore.isAcceptableToken(String(repeating: "z", count: 64)))
        XCTAssertFalse(RuleStore.isAcceptableToken(""))

        // A weak planted token file must not become the bearer token.
        let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("snatch-token-test-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: tmpDir) }
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        let planted = String(repeating: "a", count: 32)
        try planted.write(to: tmpDir.appendingPathComponent("token"), atomically: true, encoding: .utf8)
        let store = RuleStore(directory: tmpDir)
        XCTAssertNotEqual(store.bearerToken, planted)
        XCTAssertTrue(RuleStore.isAcceptableToken(store.bearerToken))

        // A well-formed token is preserved across restarts (positive control).
        let valid = String(repeating: "b2", count: 32)
        let tmpDir2 = FileManager.default.temporaryDirectory.appendingPathComponent("snatch-token-test2-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: tmpDir2) }
        try FileManager.default.createDirectory(at: tmpDir2, withIntermediateDirectories: true)
        try valid.write(to: tmpDir2.appendingPathComponent("token"), atomically: true, encoding: .utf8)
        XCTAssertEqual(RuleStore(directory: tmpDir2).bearerToken, valid)
    }

    func testInspectBinaryRejectsNonRegularFiles() {
        // /dev/zero and /dev/null must be refused up front, not hashed forever.
        for path in ["/dev/zero", "/dev/null"] {
            let result = ProcessInspector.inspectBinaryOnDisk(path: path)
            XCTAssertTrue(result.exists, "\(path) exists")
            XCTAssertNil(result.sha256, "\(path) must not be hashed")
            XCTAssertNotNil(result.error, "\(path) must produce an error")
        }
        let missing = ProcessInspector.inspectBinaryOnDisk(path: "/nonexistent/snatch-nope")
        XCTAssertFalse(missing.exists)
    }

    func testPendingFlowIDHasFullUUIDEntropy() {
        var seen = Set<String>()
        for _ in 0..<1000 {
            let id = SharedConstants.makePendingFlowID()
            XCTAssertEqual(id.count, 41) // "flow-" + full 36-char UUID
            XCTAssertTrue(id.hasPrefix("flow-"))
            XCTAssertNotNil(UUID(uuidString: String(id.dropFirst(5))))
            seen.insert(id)
        }
        XCTAssertEqual(seen.count, 1000)
    }

    // MARK: - Enhance regressions

    func testNeedsHostnamePeekForCacheAttribution() {
        // Unknown hostname (TCP): peek.
        XCTAssertTrue(RuleEngine.needsHostnamePeek(knownHostname: nil, hostnameSource: nil, isTCP: true))
        // DNS-cache attribution is not proof (shared CDN IPs): still peek so
        // TLS SNI, not the cache, decides domain rules.
        XCTAssertTrue(RuleEngine.needsHostnamePeek(knownHostname: "cdn.example.com", hostnameSource: "dns_cache", isTCP: true))
        // Flow-supplied hostname names the requested endpoint: no peek needed.
        XCTAssertFalse(RuleEngine.needsHostnamePeek(knownHostname: "api.example.com", hostnameSource: "flow", isTCP: true))
        // UDP has no ClientHello to peek.
        XCTAssertFalse(RuleEngine.needsHostnamePeek(knownHostname: nil, hostnameSource: nil, isTCP: false))
        XCTAssertFalse(RuleEngine.needsHostnamePeek(knownHostname: "cdn.example.com", hostnameSource: "dns_cache", isTCP: false))
    }

    func testCappedDataCollectorEnforcesLimit() {
        let collector = CappedDataCollector(limit: 10)
        XCTAssertTrue(collector.append(Data(repeating: 0x61, count: 6)))
        XCTAssertEqual(collector.data.count, 6)
        // Crossing the cap: refused, buffered data dropped, collector latched.
        XCTAssertFalse(collector.append(Data(repeating: 0x62, count: 5)))
        XCTAssertTrue(collector.exceededLimit)
        XCTAssertTrue(collector.data.isEmpty)
        XCTAssertFalse(collector.append(Data(repeating: 0x63, count: 1)))

        // Exactly at the cap is accepted.
        let exact = CappedDataCollector(limit: 4)
        XCTAssertTrue(exact.append(Data(repeating: 0x61, count: 4)))
        XCTAssertFalse(exact.exceededLimit)
        XCTAssertEqual(exact.data.count, 4)
    }

    // MARK: - Deeper-audit regressions

    func testCorruptRulesFileIsQuarantinedNotOverwritten() throws {
        let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("snatch-quarantine-test-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: tmpDir) }
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        let corrupt = "{ corrupt !! not json"
        try corrupt.write(to: tmpDir.appendingPathComponent("rules.json"), atomically: false, encoding: .utf8)

        let store = RuleStore(directory: tmpDir)
        // Defaults adopted in memory…
        XCTAssertEqual(store.allRules().filter { !$0.immutable }.count, 0)
        // …but the corrupt bytes survive verbatim in a quarantine sibling…
        let files = try FileManager.default.contentsOfDirectory(atPath: tmpDir.path)
        let quarantined = try XCTUnwrap(files.first { $0.contains(".corrupt-") })
        let preserved = try String(contentsOf: tmpDir.appendingPathComponent(quarantined), encoding: .utf8)
        XCTAssertEqual(preserved, corrupt)
        // …and rules.json itself is now valid, freshly-written state.
        let fresh = try String(contentsOf: tmpDir.appendingPathComponent("rules.json"), encoding: .utf8)
        XCTAssertNotEqual(fresh, corrupt)
    }

    func testReconnectBackoffDelays() {
        XCTAssertEqual(ExtensionClient.reconnectDelaySeconds(attempt: 0), 3)
        XCTAssertEqual(ExtensionClient.reconnectDelaySeconds(attempt: 1), 6)
        XCTAssertEqual(ExtensionClient.reconnectDelaySeconds(attempt: 2), 12)
        XCTAssertEqual(ExtensionClient.reconnectDelaySeconds(attempt: 3), 24)
        XCTAssertEqual(ExtensionClient.reconnectDelaySeconds(attempt: 4), 48)
        XCTAssertEqual(ExtensionClient.reconnectDelaySeconds(attempt: 5), 60)
        XCTAssertEqual(ExtensionClient.reconnectDelaySeconds(attempt: 20), 60)
        XCTAssertEqual(ExtensionClient.reconnectDelaySeconds(attempt: -1), 3)
    }

    func testSendDecisionCompletesPromptlyWithoutConnection() {
        // No XPC connection was ever opened: completion must fire (false)
        // promptly instead of being silently dropped.
        let client = ExtensionClient()
        let done = expectation(description: "sendDecision completes without connection")
        client.sendDecision(FlowDecision(pendingID: "flow-none", action: .allow)) { ok in
            XCTAssertFalse(ok)
            done.fulfill()
        }
        wait(for: [done], timeout: 2.0)
    }

    func testRunProcessDrainsLargeOutput() {
        // >64 KB of child output deadlocks a wait-then-read parent (full pipe).
        let (code, output) = WireGuardManager.runProcess(
            executable: "/usr/bin/python3",
            arguments: ["-c", "print('x' * 200000)"],
            environment: nil
        )
        XCTAssertEqual(code, 0)
        XCTAssertEqual(output.count, 200001) // payload + trailing newline
    }

    func testRunProcessReturnsDespiteGrandchildHoldingPipe() {
        // Child exits promptly but spawns a grandchild that inherits stdout and
        // sleeps holding the pipe open: EOF never arrives. The drain wait must
        // time out (grace period) and return what was captured, not wedge.
        let code = "import subprocess,sys; subprocess.Popen([sys.executable,'-c','import time; time.sleep(30)']); print('ready', flush=True)"
        let t0 = Date()
        let (status, output) = WireGuardManager.runProcess(
            executable: "/usr/bin/python3",
            arguments: ["-c", code],
            environment: nil
        )
        XCTAssertEqual(status, 0)
        XCTAssertTrue(output.contains("ready"))
        XCTAssertLessThan(Date().timeIntervalSince(t0), 20)
    }

    // MARK: - Deeper residuals (F7/F10)

    func testDNSMessageFramerDrainsPipelinedMessages() {
        func frame(_ payload: [UInt8]) -> Data {
            var d = Data([UInt8((payload.count >> 8) & 0xFF), UInt8(payload.count & 0xFF)])
            d.append(Data(payload))
            return d
        }
        var wire = frame([1, 2, 3])
        wire.append(frame([4, 5]))

        let first = DNSMessageFramer.nextMessage(in: wire)
        XCTAssertEqual(first?.message, Data([1, 2, 3]))
        let second = first.flatMap { DNSMessageFramer.nextMessage(in: $0.remaining) }
        XCTAssertEqual(second?.message, Data([4, 5]))
        XCTAssertTrue(second?.remaining.isEmpty == true)

        XCTAssertNil(DNSMessageFramer.nextMessage(in: Data()))
        XCTAssertNil(DNSMessageFramer.nextMessage(in: Data([0])))
        XCTAssertNil(DNSMessageFramer.nextMessage(in: Data([0, 5, 1, 2]))) // partial payload
        XCTAssertNotNil(DNSMessageFramer.nextMessage(in: Data([0, 0]))) // zero-length message is complete
    }

    func testUpstreamQueryLimiterBoundsConcurrency() {
        let limiter = UpstreamQueryLimiter(limit: 3)
        XCTAssertTrue(limiter.acquire())
        XCTAssertTrue(limiter.acquire())
        XCTAssertTrue(limiter.acquire())
        XCTAssertFalse(limiter.acquire()) // at limit

        limiter.release()
        XCTAssertTrue(limiter.acquire()) // slot freed

        limiter.release(); limiter.release(); limiter.release(); limiter.release() // over-release
        XCTAssertTrue(limiter.acquire())
        XCTAssertTrue(limiter.acquire())
        XCTAssertTrue(limiter.acquire())
        XCTAssertFalse(limiter.acquire()) // clamped: capacity never exceeds limit
    }

    // MARK: - Harden round 4 regressions

    func testPeekAccumulationReassemblesSplitClientHello() {
        // Build the same synthetic ClientHello as testTLSSNIExtraction.
        let host = "api.anthropic.com"
        let hostBytes = Array(host.utf8)
        var sniExt = [UInt8]()
        let listLen = 1 + 2 + hostBytes.count
        let extLen = 2 + listLen
        sniExt += [0x00, 0x00]
        sniExt += [UInt8(extLen >> 8), UInt8(extLen & 0xFF)]
        sniExt += [UInt8(listLen >> 8), UInt8(listLen & 0xFF)]
        sniExt += [0x00]
        sniExt += [UInt8(hostBytes.count >> 8), UInt8(hostBytes.count & 0xFF)]
        sniExt += hostBytes
        var body = [UInt8]()
        body += [0x03, 0x03]
        body += [UInt8](repeating: 0xAA, count: 32)
        body += [0x00]
        body += [0x00, 0x02, 0x13, 0x01]
        body += [0x01, 0x00]
        body += [UInt8(sniExt.count >> 8), UInt8(sniExt.count & 0xFF)]
        body += sniExt
        var record = [UInt8]()
        record += [0x16, 0x03, 0x01]
        let hsLen = 4 + body.count
        record += [UInt8((hsLen >> 8) & 0xFF), UInt8(hsLen & 0xFF)]
        record += [0x01, UInt8((body.count >> 16) & 0xFF), UInt8((body.count >> 8) & 0xFF), UInt8(body.count & 0xFF)]
        record += body
        let full = Data(record)

        // The evasion condition: chunk 1 alone parses to nothing.
        XCTAssertNil(TLSSNIParser.extractSNI(from: Data(full.prefix(10))))

        // Accumulating the second chunk at its offset recovers the SNI.
        var acc = PeekAccumulation.splicedBuffer(existing: Data(), chunk: Data(full.prefix(10)), readOffset: 0)
        acc = PeekAccumulation.splicedBuffer(existing: acc, chunk: Data(full.dropFirst(10)), readOffset: 10)
        XCTAssertEqual(TLSSNIParser.extractSNI(from: acc), host)

        // Re-delivered overlap (offset < buffered) must not duplicate bytes.
        let redelivered = PeekAccumulation.splicedBuffer(existing: Data(full.prefix(20)), chunk: full, readOffset: 0)
        XCTAssertEqual(redelivered, full)

        // Continue-peeking caps & protocol gating:
        // - Partial TLS ClientHello continues peeking while growing and under caps.
        let partialTLS = Data(full.prefix(10))
        XCTAssertTrue(PeekAccumulation.shouldContinuePeeking(buffer: partialTLS, growth: 10, chunkCount: 1))
        // - Zero growth stops immediately (prevents spin-loop on re-delivered buffers).
        XCTAssertFalse(PeekAccumulation.shouldContinuePeeking(buffer: partialTLS, growth: 0, chunkCount: 1))
        // - Caps on chunk count and total bytes stop peeking.
        XCTAssertFalse(PeekAccumulation.shouldContinuePeeking(buffer: partialTLS, growth: 10, chunkCount: PeekAccumulation.maxPeekChunks))
        let oversizedTLS = Data([0x16, 0x03, 0x01, 0x20, 0x00, 0x01]) + Data(repeating: 0, count: PeekAccumulation.maxPeekBytes)
        XCTAssertFalse(PeekAccumulation.shouldContinuePeeking(buffer: oversizedTLS, growth: 10, chunkCount: 1))

        // - Partial HTTP request head continues peeking until headers finish.
        let partialHTTP = Data("GET /index.html HTTP/1.1\r\n".utf8)
        XCTAssertTrue(PeekAccumulation.shouldContinuePeeking(buffer: partialHTTP, growth: partialHTTP.count, chunkCount: 1))
        let completeHTTPNoHost = Data("GET / HTTP/1.1\r\nUser-Agent: test\r\n\r\n".utf8)
        XCTAssertFalse(PeekAccumulation.shouldContinuePeeking(buffer: completeHTTPNoHost, growth: completeHTTPNoHost.count, chunkCount: 1))

        // - Non-TLS / non-HTTP protocols (raw TCP exfil, SSH banner) stop on chunk 1
        //   so zero bytes are held/passed unnecessarily and rules evaluate immediately.
        let rawExfil = Data("exfil=super-secret-api-key".utf8)
        XCTAssertFalse(PeekAccumulation.shouldContinuePeeking(buffer: rawExfil, growth: rawExfil.count, chunkCount: 1))
        let sshBanner = Data("SSH-2.0-OpenSSH_9.9\r\n".utf8)
        XCTAssertFalse(PeekAccumulation.shouldContinuePeeking(buffer: sshBanner, growth: sshBanner.count, chunkCount: 1))
    }

    func testHasApplicableDomainDenyRule() {
        let app = ProcessIdentity(
            pid: 77, path: "/Applications/Example.app/Contents/MacOS/Example",
            name: "Example", signingID: "com.example.app", teamID: "TEAM123"
        )
        let otherApp = ProcessIdentity(
            pid: 78, path: "/Applications/Other.app/Contents/MacOS/Other",
            name: "Other", signingID: "com.other.app", teamID: "TEAM999"
        )
        let allowDomain = FirewallRule(
            action: .allow,
            process: ProcessMatcher(signingID: "com.example.app"),
            host: HostMatcher(domain: "good.cdn.com"),
            persistence: .permanent
        )
        let denyDomain = FirewallRule(
            action: .deny,
            process: ProcessMatcher(signingID: "com.example.app"),
            host: HostMatcher(domain: "evil.cdn.com"),
            persistence: .permanent
        )
        let denyAnyHost = FirewallRule(
            action: .deny,
            process: ProcessMatcher(signingID: "com.example.app"),
            host: HostMatcher(ip: "198.51.100.1"),
            persistence: .permanent
        )

        XCTAssertFalse(RuleEngine.hasApplicableDomainDenyRule(process: app, rules: [allowDomain, denyAnyHost]))
        XCTAssertTrue(RuleEngine.hasApplicableDomainDenyRule(process: app, rules: [allowDomain, denyDomain]))
        XCTAssertFalse(RuleEngine.hasApplicableDomainDenyRule(process: otherApp, rules: [denyDomain]))
    }

    func testInspectBinaryRejectsOversizedFile() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("snatch-oversize-\(UUID().uuidString).bin")
        defer { try? FileManager.default.removeItem(at: url) }
        _ = FileManager.default.createFile(atPath: url.path, contents: nil)
        let fh = try FileHandle(forWritingTo: url)
        fh.truncateFile(atOffset: 3 * 1024 * 1024 * 1024) // sparse 3 GiB
        try fh.close()

        let result = ProcessInspector.inspectBinaryOnDisk(path: url.path)
        XCTAssertTrue(result.exists)
        XCTAssertNil(result.sha256)
        XCTAssertNotNil(result.error)

        // A normal small binary still inspects (positive control).
        let ok = ProcessInspector.inspectBinaryOnDisk(path: "/usr/bin/true")
        XCTAssertTrue(ok.exists)
        XCTAssertNotNil(ok.sha256)
    }

    func testDecideBatchRejectsOversizedBatch() throws {
        final class Stub: SnatchControlDelegate {
            var batchCount = -1
            func mcpGetStatus() -> [String: Any] { [:] }
            func mcpListPending() -> [PendingFlow] { [] }
            func mcpListRules() -> [FirewallRule] { [] }
            func mcpRecentConnections(limit: Int, processFilter: String?, hostFilter: String?, actionFilter: String?) -> [ConnectionEvent] { [] }
            func mcpRecentDNS(limit: Int, domainFilter: String?, actionFilter: String?) -> [DNSLogEntry] { [] }
            func mcpDecideFlow(_ d: FlowDecision) throws -> [String: Any] { [:] }
            func mcpDecideBatch(_ ds: [FlowDecision]) throws -> [String: Any] { batchCount = ds.count; return ["resolved": ds.count] }
            func mcpAddRule(_ r: FirewallRule) throws -> FirewallRule { r }
            func mcpRemoveRule(id: UUID) throws -> Bool { false }
            func mcpSetDNSBlock(domain: String, blocked: Bool) -> [String] { [] }
            func mcpSetDNSUpstream(mode: DNSUpstreamMode, dohURL: String?, dotHost: String?, dotServerName: String?, dotPort: UInt16?) -> DNSConfig { DNSConfig() }
            func mcpSetMode(_ m: FirewallMode) throws -> SnatchConfig { SnatchConfig() }
            func mcpReloadRules() -> [String: Any] { [:] }
            func mcpSetVPN(enabled: Bool, profile: String?) throws -> [String: Any] { [:] }
            func mcpImportVPNConfig(path: String, entry: String?, name: String?, activate: Bool, importAll: Bool) throws -> [String: Any] { [:] }
            func mcpRemoveVPNConfig(profile: String) throws -> [String: Any] { [:] }
            func mcpDNSSubscriptions(action: String, id: String?, name: String?, url: String?) throws -> [String: Any] { [:] }
        }
        let stub = Stub()
        let handler = MCPHandler(delegate: stub)
        func callBatch(_ n: Int) throws -> [String: Any] {
            let items = (0..<n).map { "{\"id\":\"flow-\($0)\",\"action\":\"allow\"}" }.joined(separator: ",")
            let req = Data("{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"tools/call\",\"params\":{\"name\":\"snatch_decide_batch\",\"arguments\":{\"decisions\":[\(items)]}}}".utf8)
            let resp = try XCTUnwrap(handler.handleJSONRPC(req))
            return try XCTUnwrap(JSONSerialization.jsonObject(with: resp) as? [String: Any])
        }
        let over = try callBatch(SharedConstants.maxDecideBatchItems + 1)
        let overResult = try XCTUnwrap((over["result"] as? [String: Any])?["isError"] as? Bool)
        XCTAssertTrue(overResult)
        XCTAssertEqual(stub.batchCount, -1) // delegate never reached

        _ = try callBatch(SharedConstants.maxDecideBatchItems)
        XCTAssertEqual(stub.batchCount, SharedConstants.maxDecideBatchItems)
    }

    func testAskUserModeAndPendingSuspicionReason() throws {
        XCTAssertEqual(FirewallMode(rawValue: "ask_user"), .askUser)
        XCTAssertEqual(FirewallMode.askUser.displayName, "Ask Me")

        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("snatch-test-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = RuleStore(directory: dir)
        let updated = try store.setMode(.askUser, viaMCP: true)
        XCTAssertEqual(updated.mode, .askUser)

        let flow = PendingFlow(
            id: "flow-1234",
            expiresAt: Date().addingTimeInterval(45),
            process: ProcessIdentity(pid: 99, path: "/usr/bin/curl", name: "curl", isAdHocSigned: true),
            remoteIP: "93.184.216.34",
            remoteHostname: "example.com",
            hostnameSource: "tls_sni",
            remotePort: 443,
            networkProtocol: "tcp",
            suspicionReason: "script_or_shell"
        )
        let data = try JSONCodec.makeEncoder().encode(flow)
        let decoded = try JSONCodec.makeDecoder().decode(PendingFlow.self, from: data)
        XCTAssertEqual(decoded.suspicionReason, "script_or_shell")
        XCTAssertEqual(decoded.displayTarget, "example.com:443")
    }

    // MARK: - Performance Data Structures & Caches

    func testRingBufferOrderingAndWrapAround() {
        var ring = RingBuffer<Int>(capacity: 3)
        XCTAssertTrue(ring.isEmpty)
        XCTAssertEqual(ring.orderedElements(), [])

        ring.append(1)
        ring.append(2)
        XCTAssertEqual(ring.orderedElements(), [1, 2])

        ring.append(3)
        XCTAssertEqual(ring.orderedElements(), [1, 2, 3])

        ring.append(4)
        ring.append(5)
        XCTAssertEqual(ring.count, 3)
        XCTAssertEqual(ring.orderedElements(), [3, 4, 5])

        ring.removeAll()
        XCTAssertTrue(ring.isEmpty)
        XCTAssertEqual(ring.orderedElements(), [])
    }

    func testCompiledRuleTableMatchesAndBucketing() {
        let app = ProcessIdentity(
            pid: 500,
            path: "/Applications/TestApp.app/Contents/MacOS/TestApp",
            name: "TestApp",
            signingID: "com.example.testapp",
            teamID: "TEAMXYZ"
        )
        let config = SnatchConfig(mode: .smartGuard, allowApplePlatformBinaries: false)

        let rules: [FirewallRule] = [
            FirewallRule(
                action: .allow,
                process: ProcessMatcher(teamID: "TEAMXYZ"),
                host: HostMatcher(cidr: "198.51.100.0/24"),
                persistence: .permanent,
                reason: "team_cidr"
            ),
            FirewallRule(
                action: .deny,
                process: ProcessMatcher(signingID: "com.example.testapp"),
                host: HostMatcher(domain: "*.tracker.example.com", networkProtocol: "tcp"),
                persistence: .permanent,
                reason: "deny_tracker"
            ),
            FirewallRule(
                action: .allow,
                process: ProcessMatcher(pathPrefix: "/Applications/TestApp.app/"),
                host: HostMatcher(domain: "api.example.com", port: 443),
                persistence: .permanent,
                reason: "allow_api"
            ),
            FirewallRule(
                action: .deny,
                process: ProcessMatcher(signingID: "com.example.testapp"),
                host: HostMatcher(domain: "disabled.example.com"),
                persistence: .permanent,
                enabled: false,
                reason: "disabled_rule"
            ),
            FirewallRule(
                action: .deny,
                process: ProcessMatcher(signingID: "com.example.testapp"),
                host: HostMatcher(domain: "expired.example.com"),
                persistence: .session,
                expiresAt: Date().addingTimeInterval(-60),
                reason: "expired_rule"
            )
        ]

        let compiled = CompiledRuleTable(rules: rules)
        XCTAssertEqual(compiled.count, 4) // disabled rule excluded at compile time
        XCTAssertTrue(compiled.hasApplicableDomainDenyRule(process: app))
        XCTAssertTrue(compiled.hasApplicableDomainRule(process: app))

        // Deny wildcard domain matches subdomain and beats team CIDR
        let trackerEval = RuleEngine.evaluate(
            process: app,
            remoteIP: "198.51.100.42",
            remoteHostname: "ingest.TRACKER.example.com.",
            remotePort: 443,
            networkProtocol: "tcp",
            compiledRules: compiled,
            config: config
        )
        XCTAssertEqual(trackerEval?.action, .deny)
        XCTAssertEqual(trackerEval?.reason, "deny_tracker")

        // Team CIDR matches when domain doesn't match deny
        let cidrEval = RuleEngine.evaluate(
            process: app,
            remoteIP: "198.51.100.99",
            remoteHostname: "other.example.org",
            remotePort: 8080,
            networkProtocol: "tcp",
            compiledRules: compiled,
            config: config
        )
        XCTAssertEqual(cidrEval?.action, .allow)
        XCTAssertEqual(cidrEval?.reason, "team_cidr")

        // pathPrefix + exact domain + port
        let apiEval = RuleEngine.evaluate(
            process: app,
            remoteIP: "93.184.216.34",
            remoteHostname: "api.example.com",
            remotePort: 443,
            networkProtocol: "tcp",
            compiledRules: compiled,
            config: config
        )
        XCTAssertEqual(apiEval?.action, .allow)
        XCTAssertEqual(apiEval?.reason, "allow_api")

        // Disabled and expired rules must not match
        XCTAssertNil(RuleEngine.evaluate(
            process: app,
            remoteIP: "93.184.216.34",
            remoteHostname: "disabled.example.com",
            remotePort: 443,
            networkProtocol: "tcp",
            compiledRules: compiled,
            config: config
        ))
        XCTAssertNil(RuleEngine.evaluate(
            process: app,
            remoteIP: "93.184.216.34",
            remoteHostname: "expired.example.com",
            remotePort: 443,
            networkProtocol: "tcp",
            compiledRules: compiled,
            config: config
        ))
    }

    func testPrecomputedPrivateOrLocalIP() {
        XCTAssertTrue(RuleEngine.isPrivateOrLocalIP("127.0.0.1"))
        XCTAssertTrue(RuleEngine.isPrivateOrLocalIP("10.0.1.5"))
        XCTAssertTrue(RuleEngine.isPrivateOrLocalIP("172.16.0.1"))
        XCTAssertTrue(RuleEngine.isPrivateOrLocalIP("172.31.255.254"))
        XCTAssertTrue(RuleEngine.isPrivateOrLocalIP("192.168.1.1"))
        XCTAssertTrue(RuleEngine.isPrivateOrLocalIP("100.64.0.1"))
        XCTAssertTrue(RuleEngine.isPrivateOrLocalIP("100.127.255.254"))
        XCTAssertTrue(RuleEngine.isPrivateOrLocalIP("169.254.10.20"))
        XCTAssertTrue(RuleEngine.isPrivateOrLocalIP("224.0.0.251"))
        XCTAssertTrue(RuleEngine.isPrivateOrLocalIP("fe80::1"))
        XCTAssertTrue(RuleEngine.isPrivateOrLocalIP("fd7a:115c:a1e0::1"))

        XCTAssertFalse(RuleEngine.isPrivateOrLocalIP("1.1.1.1"))
        XCTAssertFalse(RuleEngine.isPrivateOrLocalIP("9.9.9.9"))
        XCTAssertFalse(RuleEngine.isPrivateOrLocalIP("172.32.0.1"))
        XCTAssertFalse(RuleEngine.isPrivateOrLocalIP("100.128.0.1"))
        XCTAssertFalse(RuleEngine.isPrivateOrLocalIP("2606:4700:4700::1111"))
    }

    func testProcessInspectorAuditTokenCache() {
        ProcessInspector.clearCache()
        var token = audit_token_t()
        var count = mach_msg_type_number_t(MemoryLayout<audit_token_t>.size / MemoryLayout<integer_t>.size)
        let kr = withUnsafeMutablePointer(to: &token) { ptr in
            ptr.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { intPtr in
                task_info(mach_task_self_, task_flavor_t(TASK_AUDIT_TOKEN), intPtr, &count)
            }
        }
        XCTAssertEqual(kr, KERN_SUCCESS)
        let tokenData = withUnsafeBytes(of: token) { Data($0) }

        let first = ProcessInspector.inspect(auditTokenData: tokenData)
        let second = ProcessInspector.inspect(auditTokenData: tokenData)
        XCTAssertEqual(first.pid, getpid())
        XCTAssertEqual(first, second)

        ProcessInspector.clearCache()
        let third = ProcessInspector.inspect(auditTokenData: tokenData)
        XCTAssertEqual(first, third)
    }

    func testWireGuardConfigParserSanitizesAndRedactsKeys() throws {
        let privKey = Data((0..<32).map { UInt8($0 + 1) }).base64EncodedString()
        let pubKey = Data((0..<32).map { UInt8($0 + 65) }).base64EncodedString()

        let rawConf = """
        # Mullvad Zurich config
        [Interface]
        PrivateKey = \(privKey)
        Address = 10.66.1.2/32, fc00:bbbb:bbbb:bb01::1/128
        DNS = 10.64.0.1
        PostUp = echo should_be_stripped
        PreDown = echo also_stripped
        MTU = 1380

        [Peer]
        PublicKey = \(pubKey)
        AllowedIPs = 0.0.0.0/0, ::/0
        Endpoint = 193.32.127.66:51820
        """

        let parsed = try WireGuardConfigParser.parse(rawConf)
        XCTAssertTrue(parsed.strippedDNS)
        XCTAssertTrue(parsed.strippedScripts)
        XCTAssertEqual(parsed.effectiveMTU, 1380)
        XCTAssertEqual(parsed.interface.addresses.map(\.stringValue), ["10.66.1.2/32", "fc00:bbbb:bbbb:bb01::1/128"])
        XCTAssertEqual(parsed.peers.count, 1)
        XCTAssertEqual(parsed.peers[0].endpointHost, "193.32.127.66")
        XCTAssertEqual(parsed.peers[0].endpointPort, 51820)
        XCTAssertEqual(parsed.peers[0].persistentKeepalive, 25)

        // Private key must NEVER appear in String(describing:) or metadata.
        XCTAssertFalse(String(describing: parsed).contains(privKey))
        let meta = parsed.metadata(name: "mullvad-zrh")
        let metaJSON = String(data: try JSONSerialization.data(withJSONObject: meta.toDictionary()), encoding: .utf8) ?? ""
        XCTAssertFalse(metaJSON.contains(privKey))
        XCTAssertFalse(metaJSON.contains(parsed.interface.privateKeyHex))

        // Sanitized .conf must strip DNS & shell hooks while preserving keys & keepalive.
        let sanitized = parsed.toSanitizedConfString()
        XCTAssertFalse(sanitized.contains("DNS ="))
        XCTAssertFalse(sanitized.contains("PostUp"))
        XCTAssertFalse(sanitized.contains("PreDown"))
        XCTAssertTrue(sanitized.contains("PersistentKeepalive = 25"))
        XCTAssertTrue(sanitized.contains("PrivateKey = \(privKey)"))

        // UAPI format must contain hex keys, endpoint, allowed IPs, and keepalive.
        let uapi = parsed.toUAPIConfiguration()
        XCTAssertTrue(uapi.contains("private_key=\(parsed.interface.privateKeyHex)"))
        XCTAssertTrue(uapi.contains("public_key=\(parsed.peers[0].publicKeyHex)"))
        XCTAssertTrue(uapi.contains("endpoint=193.32.127.66:51820"))
        XCTAssertTrue(uapi.contains("allowed_ip=0.0.0.0/0"))
        XCTAssertTrue(uapi.contains("allowed_ip=::/0"))
        XCTAssertTrue(uapi.contains("persistent_keepalive_interval=25"))

        // Invalid private key must be rejected.
        XCTAssertThrowsError(try WireGuardConfigParser.parse(rawConf.replacingOccurrences(of: privKey, with: "not-a-valid-key")))
    }

    func testWireGuardZipImportAndManagerLifecycle() throws {
        let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("snatch-wg-test-\(UUID().uuidString)")
        let vpnDir = tmpDir.appendingPathComponent("vpn")
        let srcDir = tmpDir.appendingPathComponent("src")
        try FileManager.default.createDirectory(at: srcDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let privKey = Data((0..<32).map { UInt8($0 + 10) }).base64EncodedString()
        let pubKey = Data((0..<32).map { UInt8($0 + 80) }).base64EncodedString()
        func makeConf(endpoint: String) -> String {
            """
            [Interface]
            PrivateKey = \(privKey)
            Address = 10.66.1.10/32
            DNS = 10.64.0.1
            [Peer]
            PublicKey = \(pubKey)
            AllowedIPs = 0.0.0.0/0
            Endpoint = \(endpoint)
            """
        }

        try makeConf(endpoint: "193.32.127.66:51820").write(to: srcDir.appendingPathComponent("ch-zrh-wg-001.conf"), atomically: true, encoding: .utf8)
        try makeConf(endpoint: "193.32.127.67:51820").write(to: srcDir.appendingPathComponent("de-fra-wg-002.conf"), atomically: true, encoding: .utf8)

        let zipURL = tmpDir.appendingPathComponent("mullvad_wireguard_all.zip")
        let (zipStatus, _) = WireGuardManager.runProcess(
            executable: "/usr/bin/zip",
            arguments: ["-j", zipURL.path, srcDir.appendingPathComponent("ch-zrh-wg-001.conf").path, srcDir.appendingPathComponent("de-fra-wg-002.conf").path]
        )
        XCTAssertEqual(zipStatus, 0)

        let manager = WireGuardManager(profilesDirectory: vpnDir, enableSystemTunnel: false)
        XCTAssertFalse(manager.isAvailable)

        // Import specific relay from .zip
        let imported = try manager.importConfig(from: zipURL.path, preferredEntry: "de-fra", customName: "mullvad-fra")
        XCTAssertEqual(imported["imported"] as? Bool, true)
        XCTAssertEqual(imported["profile"] as? String, "mullvad-fra")
        XCTAssertEqual(imported["endpoint"] as? String, "193.32.127.67:51820")
        XCTAssertEqual(imported["stripped_dns"] as? Bool, true)

        // Verify stored file permissions are strictly 0600 and private key is never in statusDictionary
        let storedPath = vpnDir.appendingPathComponent("mullvad-fra.conf").path
        let attrs = try FileManager.default.attributesOfItem(atPath: storedPath)
        XCTAssertEqual((attrs[.posixPermissions] as? NSNumber)?.intValue, 0o600)

        let status = manager.statusDictionary()
        let statusJSON = String(data: try JSONSerialization.data(withJSONObject: status), encoding: .utf8) ?? ""
        XCTAssertFalse(statusJSON.contains(privKey))
        XCTAssertEqual(status["native"] as? Bool, true)
        XCTAssertEqual(status["available"] as? Bool, true)
        XCTAssertEqual(status["profiles"] as? [String], ["mullvad-fra"])

        // setEnabledSync with unknown profile fails cleanly without deadlocking
        let done = expectation(description: "setEnabledSync completes without deadlock")
        DispatchQueue.global().async {
            do {
                _ = try manager.setEnabledSync(enabled: true, profile: "__nonexistent__")
                XCTFail("Expected unknownProfile error")
            } catch {
                // Expected
            }
            done.fulfill()
        }
        wait(for: [done], timeout: 2.0)

        // Remove profile
        let removed = try manager.removeProfile(named: "mullvad-fra")
        XCTAssertEqual(removed["removed"] as? Bool, true)
        XCTAssertEqual(removed["profiles"] as? [String], [])
        XCTAssertFalse(FileManager.default.fileExists(atPath: storedPath))
    }

    func testTailscaleMagicDNSPassthroughMatchesTsNetOnlyNotPublicDomains() {
        let defaults = DNSConfig()
        XCTAssertTrue(defaults.bypassLocalDomains.contains("ts.net"))
        XCTAssertTrue(RuleEngine.isLocalBypassDomain("mac.tail784ebe.ts.net", bypassSuffixes: defaults.bypassLocalDomains))
        XCTAssertTrue(RuleEngine.isLocalBypassDomain("ts.net", bypassSuffixes: defaults.bypassLocalDomains))
        // Even an older config.json without "ts.net" in bypassLocalDomains still passes Tailscale MagicDNS names through.
        XCTAssertTrue(RuleEngine.isLocalBypassDomain("pauls-mac-studio.tail784ebe.ts.net", bypassSuffixes: []))
        XCTAssertTrue(RuleEngine.isLocalBypassDomain("pauls-mac-studio", bypassSuffixes: []))
        // Public domains must NEVER bypass Snatch Encrypted DNS (even when macOS targets 100.100.100.100).
        XCTAssertFalse(RuleEngine.isLocalBypassDomain("x.com", bypassSuffixes: defaults.bypassLocalDomains))
        XCTAssertFalse(RuleEngine.isLocalBypassDomain("github.com", bypassSuffixes: defaults.bypassLocalDomains))
        XCTAssertFalse(RuleEngine.isLocalBypassDomain("example.com", bypassSuffixes: defaults.bypassLocalDomains))
    }

    func testPineProcessDetection() {
        XCTAssertTrue(ProcessInspector.isPineProcess(
            path: "/Applications/Pine.app/Contents/MacOS/Pine",
            commandLine: nil
        ))
        XCTAssertTrue(ProcessInspector.isPineProcess(
            path: "/Users/dev/dev/pine/desktop/node_modules/.cache/pine-dev/Pine.app/Contents/MacOS/Electron",
            commandLine: "/Users/dev/dev/pine/desktop/node_modules/.cache/pine-dev/Pine.app/Contents/MacOS/Electron /Users/dev/dev/pine/desktop"
        ))
        XCTAssertTrue(ProcessInspector.isPineProcess(
            path: "/opt/homebrew/bin/node",
            commandLine: "/opt/homebrew/bin/node /Users/dev/dev/pine/bin/pine.js service"
        ))
        XCTAssertTrue(ProcessInspector.isPineProcess(
            path: "/usr/local/bin/pine",
            commandLine: "pine start"
        ))
        XCTAssertFalse(ProcessInspector.isPineProcess(
            path: "/opt/homebrew/bin/node",
            commandLine: "node /Users/dev/dev/pine-website/node_modules/.bin/vite --port 5173"
        ))
        XCTAssertFalse(ProcessInspector.isPineProcess(
            path: "/System/Volumes/Preboot/Cryptexes/OS/System/Library/PrivateFrameworks/SafariPlatformSupport.framework/Versions/A/XPCServices/com.apple.SafariPlatformSupport.Helper.xpc/Contents/MacOS/com.apple.SafariPlatformSupport.Helper",
            commandLine: nil
        ))
    }

    func testTailscaleMagicDNSParserAndResponseSynthesizer() throws {
        let json = """
        {
          "MagicDNSSuffix": "tail784ebe.ts.net",
          "Self": {
            "DNSName": "ph.tail784ebe.ts.net.",
            "TailscaleIPs": ["100.103.174.106", "fd7a:115c:a1e0::7701:ae98"]
          },
          "Peer": {
            "nodekey:abc": {
              "DNSName": "pauls-mac-studio.tail784ebe.ts.net.",
              "TailscaleIPs": ["100.98.237.46", "fd7a:115c:a1e0::5732:ed2f"]
            }
          }
        }
        """.data(using: .utf8)!

        let snapshot = try XCTUnwrap(TailscaleMagicDNSParser.parse(statusJSONData: json))
        XCTAssertEqual(snapshot.suffix, "tail784ebe.ts.net")
        XCTAssertEqual(snapshot.hosts["pauls-mac-studio.tail784ebe.ts.net"]?.ipv4, ["100.98.237.46"])
        XCTAssertEqual(snapshot.hosts["pauls-mac-studio"]?.ipv4, ["100.98.237.46"])
        XCTAssertEqual(snapshot.hosts["ph.tail784ebe.ts.net"]?.ipv4, ["100.103.174.106"])

        XCTAssertTrue(DNSWireParser.isTailscaleMagicDNSAddress("100.100.100.100"))
        XCTAssertTrue(DNSWireParser.isTailscaleMagicDNSAddress("[fd7a:115c:a1e0::53]"))
        XCTAssertTrue(DNSWireParser.isTailscaleMagicDNSAddress("fd7a:115c:a1e0::53%utun9"))
        XCTAssertFalse(DNSWireParser.isTailscaleMagicDNSAddress("9.9.9.9"))

        // Build minimal RFC 1035 A query for pauls-mac-studio.tail784ebe.ts.net
        func makeQuery(domain: String, qtype: UInt16) -> Data {
            var pkt: [UInt8] = [
                0x12, 0x34, // TxID
                0x01, 0x00, // RD=1
                0x00, 0x01, // QDCOUNT=1
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00
            ]
            for label in domain.split(separator: ".") {
                pkt.append(UInt8(label.utf8.count))
                pkt.append(contentsOf: label.utf8)
            }
            pkt.append(0x00)
            pkt.append(UInt8((qtype >> 8) & 0xFF))
            pkt.append(UInt8(qtype & 0xFF))
            pkt.append(contentsOf: [0x00, 0x01]) // IN
            return Data(pkt)
        }

        let aQuery = makeQuery(domain: "pauls-mac-studio.tail784ebe.ts.net", qtype: 1)
        let aResp = try XCTUnwrap(DNSWireParser.synthesizeAddressResponse(
            for: aQuery,
            ipv4s: ["100.98.237.46"],
            ttl: 30,
            rcode: 0
        ))
        let parsedA = DNSWireParser.parseAnswerIPs(from: aResp)
        XCTAssertEqual(parsedA.count, 1)
        XCTAssertEqual(parsedA[0].domain, "pauls-mac-studio.tail784ebe.ts.net")
        XCTAssertEqual(parsedA[0].ip, "100.98.237.46")
        XCTAssertEqual(parsedA[0].ttl, 30)

        let aaaaQuery = makeQuery(domain: "pauls-mac-studio.tail784ebe.ts.net", qtype: 28)
        let aaaaResp = try XCTUnwrap(DNSWireParser.synthesizeAddressResponse(
            for: aaaaQuery,
            ipv6s: ["fd7a:115c:a1e0::5732:ed2f"],
            ttl: 30,
            rcode: 0
        ))
        let parsedAAAA = DNSWireParser.parseAnswerIPs(from: aaaaResp)
        XCTAssertEqual(parsedAAAA.count, 1)
        XCTAssertEqual(parsedAAAA[0].ip, "fd7a:115c:a1e0::5732:ed2f")

        // HTTPS (type 65) query gets instant NOERROR with 0 answers (NODATA)
        let httpsQuery = makeQuery(domain: "pauls-mac-studio.tail784ebe.ts.net", qtype: 65)
        let httpsResp = try XCTUnwrap(DNSWireParser.synthesizeAddressResponse(
            for: httpsQuery,
            ipv4s: ["100.98.237.46"],
            ttl: 30,
            rcode: 0
        ))
        XCTAssertEqual(httpsResp[3] & 0x0F, 0) // NOERROR
        XCTAssertEqual(httpsResp[7], 0)        // ANCOUNT = 0
    }

    // MARK: - Rich Metadata Parsers (JA4, HTTP, ProtocolFingerprinter, DNS Metrics, Redaction)

    func testTLSClientHelloJA4AndALPNExtraction() throws {
        // Build a synthetic TLS 1.3 ClientHello with GREASE cipher/ext, SNI, ALPN("h2"), supported_versions(0x0304), sig_algs
        var exts: [UInt8] = []
        // GREASE extension 0x1a1a
        exts.append(contentsOf: [0x1a, 0x1a, 0x00, 0x00])
        // SNI: api.example.com
        let hostBytes = Array("api.example.com".utf8)
        let sniEntryLen = 1 + 2 + hostBytes.count
        let sniListLen = sniEntryLen
        let sniExtLen = 2 + sniListLen
        exts.append(contentsOf: [0x00, 0x00, UInt8(sniExtLen >> 8), UInt8(sniExtLen & 0xFF)])
        exts.append(contentsOf: [UInt8(sniListLen >> 8), UInt8(sniListLen & 0xFF)])
        exts.append(0x00)
        exts.append(contentsOf: [UInt8(hostBytes.count >> 8), UInt8(hostBytes.count & 0xFF)])
        exts.append(contentsOf: hostBytes)
        // ALPN: "h2"
        exts.append(contentsOf: [0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, 0x68, 0x32])
        // supported_versions: GREASE 0x2a2a + TLS 1.3 (0x0304) + TLS 1.2 (0x0303)
        exts.append(contentsOf: [0x00, 0x2b, 0x00, 0x07, 0x06, 0x2a, 0x2a, 0x03, 0x04, 0x03, 0x03])
        // signature_algorithms: 0x0403, 0x0804
        exts.append(contentsOf: [0x00, 0x0d, 0x00, 0x06, 0x00, 0x04, 0x04, 0x03, 0x08, 0x04])
        // ECH extension 0xfe0d
        exts.append(contentsOf: [0xfe, 0x0d, 0x00, 0x02, 0x00, 0x00])

        var body: [UInt8] = [0x03, 0x03] // legacy TLS 1.2
        body.append(contentsOf: [UInt8](repeating: 0xAA, count: 32)) // random
        body.append(0x00) // session ID len
        // Ciphers: GREASE 0x0a0a + 0x1301 + 0x1302
        body.append(contentsOf: [0x00, 0x06, 0x0a, 0x0a, 0x13, 0x01, 0x13, 0x02])
        body.append(contentsOf: [0x01, 0x00]) // compression
        body.append(contentsOf: [UInt8(exts.count >> 8), UInt8(exts.count & 0xFF)])
        body.append(contentsOf: exts)

        var handshake: [UInt8] = [0x01, UInt8((body.count >> 16) & 0xFF), UInt8((body.count >> 8) & 0xFF), UInt8(body.count & 0xFF)]
        handshake.append(contentsOf: body)

        var record: [UInt8] = [0x16, 0x03, 0x01, UInt8((handshake.count >> 8) & 0xFF), UInt8(handshake.count & 0xFF)]
        record.append(contentsOf: handshake)

        let meta = try XCTUnwrap(TLSSNIParser.parseClientHello(from: Data(record)))
        XCTAssertEqual(meta.sni, "api.example.com")
        XCTAssertEqual(meta.tlsVersion, "1.3")
        XCTAssertEqual(meta.alpn, "h2")
        XCTAssertEqual(meta.cipherCount, 2) // GREASE filtered
        XCTAssertTrue(meta.hasECH)
        XCTAssertTrue(meta.ja4.hasPrefix("t13d0205h2_"))
        XCTAssertEqual(meta.ja4.split(separator: "_").count, 3)

        let fp = ProtocolFingerprinter.inspect(Data(record))
        XCTAssertEqual(fp.protocolHint, "tls")
        XCTAssertEqual(fp.hostname, "api.example.com")
        XCTAssertEqual(fp.tls?.ja4, meta.ja4)
    }

    func testHTTPRequestMetadataStripsQueryAndIgnoresSecrets() throws {
        let req = """
        POST /v1/upload?api_key=supersecret123&token=xyz#frag HTTP/1.1\r
        Host: drop.example.org:8080\r
        Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secret\r
        Cookie: session=topsecret\r
        User-Agent: CustomUploader/1.0\r
        Content-Length: 4096\r
        \r
        secret-body-data
        """
        let meta = try XCTUnwrap(HTTPHostParser.parseRequest(from: Data(req.utf8)))
        XCTAssertEqual(meta.host, "drop.example.org")
        XCTAssertEqual(meta.method, "POST")
        XCTAssertEqual(meta.path, "/v1/upload") // query & fragment stripped
        XCTAssertEqual(meta.userAgent, "CustomUploader/1.0")
        XCTAssertEqual(meta.contentLength, 4096)

        // SSH banner & SOCKS5 fingerprinting
        let sshFP = ProtocolFingerprinter.inspect(Data("SSH-2.0-OpenSSH_9.8\r\n".utf8))
        XCTAssertEqual(sshFP.protocolHint, "ssh")
        XCTAssertEqual(sshFP.protocolBanner, "SSH-2.0-OpenSSH_9.8")

        let socksFP = ProtocolFingerprinter.inspect(Data([0x05, 0x01, 0x00]))
        XCTAssertEqual(socksFP.protocolHint, "socks5")
    }

    func testDNSDomainMetricsAndResponseMetadata() throws {
        let normal = DNSDomainMetrics.analyze("api.github.com")
        let tunnel = DNSDomainMetrics.analyze("a9f8c7b6e5d4k3j2m1n0p9q8r7s6t5u4v3w2x1y0z9.exfil.evil.tld")
        XCTAssertLessThan(normal.subdomainEntropy, 2.0)
        XCTAssertGreaterThan(tunnel.subdomainEntropy, 3.8)
        XCTAssertGreaterThanOrEqual(tunnel.maxLabelLength, 40)

        // Parse NXDOMAIN response metadata
        var query: [UInt8] = [0xab, 0xcd, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]
        query.append(contentsOf: [4, 0x74, 0x65, 0x73, 0x74, 3, 0x63, 0x6f, 0x6d, 0x00, 0x00, 0x01, 0x00, 0x01])
        let blockedResp = try XCTUnwrap(DNSWireParser.synthesizeBlockedResponse(for: Data(query)))
        let parsed = try XCTUnwrap(DNSWireParser.parseResponse(from: blockedResp))
        XCTAssertEqual(parsed.rcode, 3)
        XCTAssertEqual(parsed.rcodeName, "NXDOMAIN")
    }

    func testProcessInspectorRedactsSecretsAndChecksAncestry() {
        let dirty = "curl -H 'Authorization: Bearer mySuperSecretToken12345' --api-key=sk-1234567890abcdefghijklmnop https://alice:hunter2@api.example.com/v1"
        let clean = ProcessInspector.redactSensitiveCommandLine(dirty)
        XCTAssertFalse(clean.contains("mySuperSecretToken12345"))
        XCTAssertFalse(clean.contains("sk-1234567890abcdefghijklmnop"))
        XCTAssertFalse(clean.contains("hunter2"))
        XCTAssertTrue(clean.contains("<redacted>"))

        let ancestry = ProcessInspector.ancestryForPID(getpid())
        XCTAssertFalse(ancestry.isEmpty)

        let hash = ProcessInspector.cachedBinarySHA256(forPath: "/usr/bin/true")
        XCTAssertEqual(hash?.count, 64)
    }

    // MARK: - Persistent SQLite WAL TelemetryStore & Security Sweep Engine

    func testTelemetryStoreIngestionFlowByteDeltasAndNoDoubleCounting() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("snatch-telemetry-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = TelemetryStore(databaseURL: dir.appendingPathComponent("telemetry.db"))

        let now = Date()
        let flowUUID = UUID()
        let proc = ProcessIdentity(
            pid: 4242,
            path: "/Applications/Demo.app/Contents/MacOS/Demo",
            name: "Demo",
            signingID: "com.example.demo",
            teamID: "TEAMDEMO",
            uid: 501,
            ancestry: ["launchd", "Demo"],
            binarySHA256: String(repeating: "a", count: 64)
        )

        let conn = ConnectionEvent(
            flowID: flowUUID,
            timestamp: now,
            process: proc,
            direction: "outbound",
            localPort: 54321,
            remoteIP: "93.184.216.34",
            remoteHostname: "api.example.com",
            hostnameSource: "tls_sni",
            dnsCorrelated: "tls_sni",
            remotePort: 443,
            networkProtocol: "tcp",
            action: "allowed",
            reason: "smart_guard_tier2_audit",
            state: "active",
            viaVPN: true,
            bytesOut: 0,
            bytesIn: 0,
            tlsVersion: "1.3",
            tlsALPN: "h2",
            ja4: "t13d1516h2_8daaf6152771_b0da82dd1658",
            protocolHint: "tls"
        )
        store.recordConnection(conn)

        // Periodic stats update #1: 100 KB out, 20 KB in
        store.applyFlowUpdate(FlowReportUpdate(
            flowID: flowUUID,
            bytesOut: 100_000,
            bytesIn: 20_000,
            durationMs: 1500,
            closed: false,
            timestamp: now.addingTimeInterval(1.5)
        ))
        // Periodic stats update #2 (cumulative counters from NEFilterReport): 250 KB out, 50 KB in
        store.applyFlowUpdate(FlowReportUpdate(
            flowID: flowUUID,
            bytesOut: 250_000,
            bytesIn: 50_000,
            durationMs: 4200,
            closed: true,
            timestamp: now.addingTimeInterval(4.2)
        ))

        let queried = store.queryConnections(ConnectionQueryFilter(process: "Demo", ja4: "t13d1516h2"))
        XCTAssertEqual(queried.count, 1)
        XCTAssertEqual(queried[0].bytesOut, 250_000)
        XCTAssertEqual(queried[0].bytesIn, 50_000)
        XCTAssertEqual(queried[0].durationMs, 4200)
        XCTAssertEqual(queried[0].state, "closed")
        XCTAssertTrue(queried[0].viaVPN)
        XCTAssertEqual(queried[0].process.ancestry, ["launchd", "Demo"])

        // Verify hourly rollup and seen_pairs applied deltas cleanly without double-counting
        let summary = store.trafficSummary(TrafficSummaryQuery(
            since: now.addingTimeInterval(-3600),
            until: now.addingTimeInterval(3600),
            groupBy: "process"
        ))
        XCTAssertEqual(summary.count, 1)
        XCTAssertEqual(summary[0]["bytes_out"] as? Int64, 250_000)
        XCTAssertEqual(summary[0]["bytes_in"] as? Int64, 50_000)

        let baseline = store.baselineLookup(process: "Demo", host: "api.example.com")
        XCTAssertEqual(baseline.count, 1)
        XCTAssertEqual(baseline[0]["total_bytes_out"] as? Int64, 250_000)
        XCTAssertEqual(baseline[0]["total_bytes_in"] as? Int64, 50_000)
        XCTAssertEqual(baseline[0]["ja4_seen"] as? String, "t13d1516h2_8daaf6152771_b0da82dd1658")

        let stats = store.stats()
        XCTAssertEqual(stats.flowCount, 1)
        XCTAssertEqual(stats.totalBytesOutRecorded, 250_000)
        XCTAssertEqual(stats.totalBytesInRecorded, 50_000)
    }

    func testTelemetryStoreAnomalyDetectorsAndRetentionPruning() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("snatch-anomalies-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = TelemetryStore(
            databaseURL: dir.appendingPathComponent("telemetry.db"),
            rawRetentionDays: 30,
            hourlyRetentionDays: 365
        )

        let now = Date()
        var conns: [ConnectionEvent] = []
        var dnsEntries: [DNSLogEntry] = []

        // 1. Exfiltration + suspicious unsigned /tmp binary + binary drift (2 hashes at same path)
        let dropper1 = ProcessIdentity(
            pid: 9001,
            path: "/tmp/dropper",
            name: "dropper",
            isAdHocSigned: true,
            ancestry: ["launchd", "Terminal", "zsh", "dropper"],
            binarySHA256: String(repeating: "1", count: 64)
        )
        let dropper2 = ProcessIdentity(
            pid: 9002,
            path: "/tmp/dropper",
            name: "dropper",
            isAdHocSigned: true,
            ancestry: ["launchd", "Terminal", "zsh", "dropper"],
            binarySHA256: String(repeating: "2", count: 64)
        )
        conns.append(ConnectionEvent(
            timestamp: now.addingTimeInterval(-600),
            process: dropper1,
            remoteIP: "198.51.100.42",
            remoteHostname: "exfil.badguy.test",
            hostnameSource: "tls_sni",
            dnsCorrelated: "tls_sni",
            remotePort: 443,
            networkProtocol: "tcp",
            action: "allowed",
            reason: "suspicious_path",
            bytesOut: 12_000_000,
            bytesIn: 12_000
        ))
        conns.append(ConnectionEvent(
            timestamp: now.addingTimeInterval(-300),
            process: dropper2,
            remoteIP: "1.1.1.1",
            remoteHostname: nil,
            hostnameSource: nil,
            dnsCorrelated: "no_dns_raw_ip",
            remotePort: 443,
            networkProtocol: "tcp",
            action: "allowed",
            reason: "raw_ip_unusual_port",
            bytesOut: 4096,
            bytesIn: 1024
        ))

        // 2. Periodic C2 beacon (8 hits every 60s)
        let beaconProc = ProcessIdentity(pid: 9100, path: "/usr/local/bin/agent", name: "agent", isAdHocSigned: true)
        for i in 0..<8 {
            conns.append(ConnectionEvent(
                timestamp: now.addingTimeInterval(Double(-1000 + i * 60)),
                process: beaconProc,
                remoteIP: "203.0.113.77",
                remoteHostname: "c2.beacon.test",
                hostnameSource: "tls_sni",
                dnsCorrelated: "tls_sni",
                remotePort: 8443,
                networkProtocol: "tcp",
                action: "allowed",
                bytesOut: 512,
                bytesIn: 256
            ))
        }

        // 3. Port scanner (14 distinct ports) + deny burst (6 denies on one target)
        let scanner = ProcessIdentity(pid: 9200, path: "/usr/bin/nc", name: "nc", isPlatformBinary: true)
        for p in 1000..<1014 {
            conns.append(ConnectionEvent(
                timestamp: now.addingTimeInterval(-200),
                process: scanner,
                remoteIP: "198.51.100.99",
                remotePort: UInt16(p),
                networkProtocol: "tcp",
                action: "denied",
                reason: "rule_deny"
            ))
        }
        for _ in 0..<6 {
            conns.append(ConnectionEvent(
                timestamp: now.addingTimeInterval(-150),
                process: scanner,
                remoteIP: "198.51.100.99",
                remotePort: 22,
                networkProtocol: "tcp",
                action: "denied",
                reason: "rule_deny"
            ))
        }

        // 4. Inbound connection
        conns.append(ConnectionEvent(
            timestamp: now.addingTimeInterval(-100),
            process: dropper1,
            direction: "inbound",
            localPort: 4444,
            remoteIP: "203.0.113.88",
            remotePort: 51234,
            networkProtocol: "tcp",
            action: "allowed",
            reason: "inbound_observed",
            bytesOut: 1024,
            bytesIn: 2048
        ))

        // 5. DNS tunneling (high-entropy label) + NXDOMAIN spike (12 unique NXDOMAINs)
        for i in 0..<12 {
            let randomHex = String(format: "a9f8c7b6e5d4k3j2m1n0p9q8r7s6t5u4v3%02d", i)
            dnsEntries.append(DNSLogEntry(
                timestamp: now.addingTimeInterval(Double(-120 + i)),
                domain: "\(randomHex).tunnel.evil.test",
                queryType: "TXT",
                process: dropper1,
                action: "forwarded",
                rcode: "NXDOMAIN",
                upstream: "https://9.9.9.9/dns-query",
                latencyMs: 12.0
            ))
        }

        // 5b. Local mDNS / reverse-DNS noise must NOT be flagged as dns_tunneling
        dnsEntries.append(DNSLogEntry(
            timestamp: now.addingTimeInterval(-90),
            domain: "a9f8c7b6e5d4k3j2m1n0p9q8r7s6t5u4v3._airplay._tcp.local",
            queryType: "PTR",
            process: beaconProc,
            action: "local_passthrough",
            rcode: "NOERROR"
        ))
        dnsEntries.append(DNSLogEntry(
            timestamp: now.addingTimeInterval(-85),
            domain: "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa",
            queryType: "PTR",
            process: beaconProc,
            action: "local_passthrough",
            rcode: "NXDOMAIN"
        ))

        // 6. Old flow from 45 days ago (should be pruned from raw flows, preserved in hourly rollups)
        conns.append(ConnectionEvent(
            timestamp: now.addingTimeInterval(-45 * 86_400),
            process: beaconProc,
            remoteIP: "93.184.216.34",
            remoteHostname: "old.example.com",
            remotePort: 443,
            networkProtocol: "tcp",
            action: "allowed",
            bytesOut: 99_000,
            bytesIn: 11_000
        ))

        store.ingestBatch(TelemetryBatch(connections: conns, dnsEntries: dnsEntries))

        // Run all 10 anomaly detectors over the last 24h
        let report = store.detectAnomalies(AnomalyQuery(
            since: now.addingTimeInterval(-86_400),
            until: now.addingTimeInterval(60),
            minExfilBytes: 5 * 1024 * 1024,
            minBeaconHits: 6
        ))
        let findings = try XCTUnwrap(report["findings"] as? [String: [[String: Any]]])
        XCTAssertFalse((findings["first_seen"] ?? []).isEmpty, "Expected first_seen findings")
        XCTAssertFalse((findings["exfiltration"] ?? []).isEmpty, "Expected exfiltration findings")
        XCTAssertFalse((findings["beaconing"] ?? []).isEmpty, "Expected beaconing findings")
        let dnsTunnelFindings = findings["dns_tunneling"] ?? []
        XCTAssertFalse(dnsTunnelFindings.isEmpty, "Expected dns_tunneling findings")
        XCTAssertFalse(dnsTunnelFindings.contains {
            let dom = ($0["registrable_domain"] as? String) ?? ""
            return dom.hasSuffix(".local") || dom.hasSuffix(".arpa")
        }, "Local/mDNS/arpa domains must be excluded from dns_tunneling")
        XCTAssertFalse((findings["dns_bypass"] ?? []).isEmpty, "Expected dns_bypass findings")
        XCTAssertFalse((findings["binary_drift"] ?? []).isEmpty, "Expected binary_drift findings")
        XCTAssertFalse((findings["suspicious_procs"] ?? []).isEmpty, "Expected suspicious_procs findings")
        XCTAssertFalse((findings["port_scan"] ?? []).isEmpty, "Expected port_scan findings")
        XCTAssertFalse((findings["deny_bursts"] ?? []).isEmpty, "Expected deny_bursts findings")
        XCTAssertFalse((findings["inbound"] ?? []).isEmpty, "Expected inbound findings")

        // Verify process timeline bundles DNS + connections + baselines + binary sightings
        let timeline = store.processTimeline(
            process: "dropper",
            pid: nil,
            since: now.addingTimeInterval(-3600),
            until: now.addingTimeInterval(60)
        )
        XCTAssertEqual((timeline["binary_sightings"] as? [[String: Any]])?.count, 2)
        XCTAssertGreaterThanOrEqual((timeline["dns_count"] as? Int) ?? 0, 12)
        XCTAssertGreaterThanOrEqual((timeline["connection_count"] as? Int) ?? 0, 3)

        // Verify pruning removes 45-day-old raw flow while preserving its hourly rollup
        let beforePrune = store.stats().flowCount
        store.pruneExpiredData(now: now)
        let afterPrune = store.stats().flowCount
        XCTAssertEqual(afterPrune, beforePrune - 1)

        // Querying 60-day summary transparently hits traffic_hourly and still finds old.example.com
        let longSummary = store.trafficSummary(TrafficSummaryQuery(
            since: now.addingTimeInterval(-60 * 86_400),
            until: now.addingTimeInterval(60),
            groupBy: "domain",
            domain: "old.example.com"
        ))
        XCTAssertEqual(longSummary.count, 1)
        XCTAssertEqual(longSummary[0]["bytes_out"] as? Int64, 99_000)
    }

    func testMCPSecuritySweepToolsRoundTrip() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("snatch-mcp-sweep-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let telemetry = TelemetryStore(databaseURL: dir.appendingPathComponent("telemetry.db"))

        let proc = ProcessIdentity(pid: 777, path: "/Applications/Test.app/Contents/MacOS/Test", name: "Test", signingID: "com.test.app")
        telemetry.recordConnection(ConnectionEvent(
            process: proc,
            remoteIP: "93.184.216.34",
            remoteHostname: "api.test.org",
            hostnameSource: "tls_sni",
            dnsCorrelated: "tls_sni",
            remotePort: 443,
            networkProtocol: "tcp",
            action: "allowed",
            bytesOut: 64_000,
            bytesIn: 128_000
        ))

        final class TelemetryStub: SnatchControlDelegate {
            let store: TelemetryStore
            init(store: TelemetryStore) { self.store = store }
            func mcpGetStatus() -> [String: Any] { ["mode": "smart_guard", "filter_running": true, "dns_proxy_running": true] }
            func mcpListPending() -> [PendingFlow] { [] }
            func mcpListRules() -> [FirewallRule] { [] }
            func mcpRecentConnections(limit: Int, processFilter: String?, hostFilter: String?, actionFilter: String?) -> [ConnectionEvent] { [] }
            func mcpRecentDNS(limit: Int, domainFilter: String?, actionFilter: String?) -> [DNSLogEntry] { [] }
            func mcpDecideFlow(_ d: FlowDecision) throws -> [String: Any] { [:] }
            func mcpDecideBatch(_ ds: [FlowDecision]) throws -> [String: Any] { [:] }
            func mcpAddRule(_ r: FirewallRule) throws -> FirewallRule { r }
            func mcpRemoveRule(id: UUID) throws -> Bool { false }
            func mcpSetDNSBlock(domain: String, blocked: Bool) -> [String] { [] }
            func mcpSetDNSUpstream(mode: DNSUpstreamMode, dohURL: String?, dotHost: String?, dotServerName: String?, dotPort: UInt16?) -> DNSConfig { DNSConfig() }
            func mcpSetMode(_ m: FirewallMode) throws -> SnatchConfig { SnatchConfig() }
            func mcpReloadRules() -> [String: Any] { [:] }
            func mcpSetVPN(enabled: Bool, profile: String?) throws -> [String: Any] { [:] }
            func mcpImportVPNConfig(path: String, entry: String?, name: String?, activate: Bool, importAll: Bool) throws -> [String: Any] { [:] }
            func mcpRemoveVPNConfig(profile: String) throws -> [String: Any] { [:] }
            func mcpDNSSubscriptions(action: String, id: String?, name: String?, url: String?) throws -> [String: Any] { [:] }

            func mcpQueryConnections(_ filter: ConnectionQueryFilter) -> [ConnectionEvent] { store.queryConnections(filter) }
            func mcpQueryDNS(_ filter: DNSQueryFilter) -> [DNSLogEntry] { store.queryDNS(filter) }
            func mcpTrafficSummary(_ query: TrafficSummaryQuery) -> [[String: Any]] { store.trafficSummary(query) }
            func mcpDetectAnomalies(_ query: AnomalyQuery) -> [String: Any] { store.detectAnomalies(query) }
            func mcpProcessTimeline(process: String?, pid: Int32?, since: Date, until: Date, limit: Int) -> [String: Any] {
                store.processTimeline(process: process, pid: pid, since: since, until: until, limit: limit)
            }
            func mcpBaselineLookup(process: String?, host: String?, limit: Int) -> [[String: Any]] {
                store.baselineLookup(process: process, host: host, limit: limit)
            }
            func mcpTelemetryStats() -> TelemetryDBStats? { store.stats() }
            func mcpSecuritySweep(windowHours: Double, minExfilBytes: Int64, minBeaconHits: Int) -> [String: Any] {
                ["window_hours": windowHours, "anomalies": store.detectAnomalies(AnomalyQuery())]
            }
        }

        let stub = TelemetryStub(store: telemetry)
        let handler = MCPHandler(delegate: stub)

        func callTool(_ name: String, args: [String: Any] = [:]) throws -> [String: Any] {
            let payload: [String: Any] = [
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": ["name": name, "arguments": args]
            ]
            let req = try JSONSerialization.data(withJSONObject: payload)
            let respData = try XCTUnwrap(handler.handleJSONRPC(req))
            let resp = try XCTUnwrap(JSONSerialization.jsonObject(with: respData) as? [String: Any])
            let result = try XCTUnwrap(resp["result"] as? [String: Any])
            XCTAssertEqual(result["isError"] as? Bool, false, "Tool \(name) returned error: \(result)")
            let content = try XCTUnwrap((result["content"] as? [[String: Any]])?.first?["text"] as? String)
            return try XCTUnwrap(JSONSerialization.jsonObject(with: Data(content.utf8)) as? [String: Any])
        }

        let compactRes = try callTool("snatch_query_connections", args: ["process": "Test", "compact": true])
        XCTAssertEqual(compactRes["count"] as? Int, 1)

        let summaryRes = try callTool("snatch_traffic_summary", args: ["group_by": "domain", "since_hours": 24])
        XCTAssertEqual(summaryRes["count"] as? Int, 1)

        let baseRes = try callTool("snatch_baseline_lookup", args: ["process": "Test", "host": "api.test.org"])
        XCTAssertEqual(baseRes["seen_before"] as? Bool, true)

        let statsRes = try callTool("snatch_telemetry_stats")
        XCTAssertEqual(statsRes["flowCount"] as? Int, 1)

        let sweepRes = try callTool("snatch_security_sweep", args: ["window_hours": 12])
        XCTAssertEqual(sweepRes["window_hours"] as? Double, 12.0)

        let timelineRes = try callTool("snatch_process_timeline", args: ["process": "Test"])
        XCTAssertEqual(timelineRes["connection_count"] as? Int, 1)

        let socketsRes = try callTool("snatch_listening_sockets", args: ["include_loopback": true])
        XCTAssertNotNil(socketsRes["sockets"])
    }

    // MARK: - Menu Bar Icon Preference

    func testMenuBarIconPreferenceDefaultsToVisibleAndPersists() throws {
        let suite = "snatch-tests-\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }

        XCTAssertTrue(MenuBarIconPreference(defaults: defaults).isVisible)
        MenuBarIconPreference(defaults: defaults).isVisible = false
        XCTAssertFalse(MenuBarIconPreference(defaults: defaults).isVisible)
        MenuBarIconPreference(defaults: defaults).isVisible = true
        XCTAssertTrue(MenuBarIconPreference(defaults: defaults).isVisible)
    }

    func testPanelOpensAtLaunchOnlyForManualLaunchWithHiddenIcon() {
        func opens(_ iconVisible: Bool, _ isOpenEvent: Bool, _ isLoginItem: Bool) -> Bool {
            MenuBarIconPreference.shouldOpenPanelAtLaunch(
                iconVisible: iconVisible, isOpenEvent: isOpenEvent, isLoginItem: isLoginItem
            )
        }
        XCTAssertTrue(opens(false, true, false))
        XCTAssertFalse(opens(false, true, true), "login launches stay silent")
        XCTAssertFalse(opens(false, false, false), "unknown launches stay silent")
        XCTAssertFalse(opens(true, true, false), "the icon is already reachable")
    }
}
