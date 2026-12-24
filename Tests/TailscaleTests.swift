import XCTest

final class TailscaleTests: XCTestCase {
    private let statusJSON = Data("""
    {
      "BackendState": "Running",
      "Peer": {
        "a": {"DNSName": "nas.tail0.ts.net.", "TailscaleIPs": ["100.64.0.2", "fd7a::2"], "Online": true, "ExitNodeOption": true, "ExitNode": true},
        "b": {"DNSName": "phone.tail0.ts.net.", "TailscaleIPs": ["100.64.0.3"], "Online": true, "ExitNodeOption": false},
        "c": {"DNSName": "se-sto-wg-001.mullvad.ts.net.", "TailscaleIPs": ["100.64.0.4"], "Online": true, "ExitNodeOption": true,
              "Location": {"Country": "Sweden", "City": "Stockholm"}},
        "d": {"HostName": "attic", "TailscaleIPs": ["100.64.0.5"], "Online": false, "ExitNodeOption": true}
      }
    }
    """.utf8)

    func testParsesExitNodesWithOwnNodesFirst() throws {
        let status = try XCTUnwrap(TailscaleStatus(statusJSONData: statusJSON))
        XCTAssertTrue(status.isRunning)
        XCTAssertEqual(status.exitNodes.map(\.name), ["attic", "nas", "se-sto-wg-001"])
        XCTAssertEqual(status.activeExitNode?.id, "100.64.0.2")
        XCTAssertEqual(status.exitNodes.map(\.isOnline), [false, true, true])
        XCTAssertEqual(status.exitNodes.last?.country, "Sweden")

        let dict = status.dictionary(splitDNSDomains: ["corp.example"])
        XCTAssertEqual(dict["exit_nodes_available"] as? Int, 3)
        XCTAssertEqual((dict["exit_node"] as? [String: Any])?["name"] as? String, "nas")
        XCTAssertTrue(JSONSerialization.isValidJSONObject(dict))
    }

    func testStoppedOrInvalidStatus() throws {
        let stopped = try XCTUnwrap(TailscaleStatus(statusJSONData: Data(#"{"BackendState":"Stopped","Peer":null}"#.utf8)))
        XCTAssertFalse(stopped.isRunning)
        XCTAssertTrue(stopped.exitNodes.isEmpty)
        XCTAssertNil(TailscaleStatus(statusJSONData: Data("not json".utf8)))
    }

    func testSplitDNSParser() {
        func parse(_ json: String) -> [String] {
            TailscaleSplitDNSParser.parse(dnsStatusJSONData: Data(json.utf8))
        }
        let routes = #""SplitDNSRoutes":{"ts.net.":[],"tail0.ts.net.":[],"Corp.Example.":[{"Addr":"10.0.0.53"}],"64.100.in-addr.arpa.":[],".":[]}"#
        XCTAssertEqual(parse("{\"TailscaleDNS\":true,\(routes)}"), ["64.100.in-addr.arpa", "corp.example"])
        XCTAssertEqual(parse("{\"TailscaleDNS\":false,\(routes)}"), [], "this Mac ignores Tailscale DNS")
        XCTAssertEqual(parse(#"{"TailscaleDNS":true,"SplitDNSRoutes":null}"#), [])
        XCTAssertEqual(parse("unknown flag: --json"), [])
    }

    func testSplitDNSMatchingStaysInsideTheRoute() {
        let snapshot = TailscaleMagicDNSSnapshot(suffix: "tail0.ts.net", splitDNSDomains: ["corp.example"])
        XCTAssertTrue(snapshot.isSplitDNSDomain("corp.example"))
        XCTAssertTrue(snapshot.isSplitDNSDomain("Git.Corp.Example."))
        XCTAssertFalse(snapshot.isSplitDNSDomain("notcorp.example"))
        XCTAssertFalse(snapshot.isSplitDNSDomain("corp.example.com"))
        XCTAssertFalse(TailscaleMagicDNSSnapshot(suffix: "tail0.ts.net").isSplitDNSDomain("corp.example"))
    }

    func testSnapshotFromAnOlderAppStillDecodes() throws {
        let old = Data(#"{"suffix":"tail0.ts.net","hosts":{}}"#.utf8)
        let decoded = try JSONCodec.makeDecoder().decode(TailscaleMagicDNSSnapshot.self, from: old)
        XCTAssertFalse(decoded.isSplitDNSDomain("corp.example"))
    }
}
