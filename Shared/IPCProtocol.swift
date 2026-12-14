import Foundation

/// Methods exported by the Network System Extension to the Snatch Host App over XPC.
@objc public protocol SnatchExtensionXPCProtocol {
    func registerHost(reply: @escaping (Bool) -> Void)
    func updateConfig(_ jsonData: Data, reply: @escaping (Bool) -> Void)
    func updateRules(_ jsonData: Data, reply: @escaping (Bool) -> Void)
    func updateSubscribedBlocklist(_ data: Data, reply: @escaping (Bool) -> Void)
    func updateTailscaleDNS(_ jsonData: Data, reply: @escaping (Bool) -> Void)
    func setAgentConnected(_ connected: Bool, reply: @escaping (Bool) -> Void)
    func setControlPlaneIdentity(_ jsonData: Data, reply: @escaping (Bool) -> Void)
    func submitDecision(_ jsonData: Data, reply: @escaping (Bool) -> Void)
    func fetchStats(reply: @escaping (Data?) -> Void)
    func fetchSnapshot(reply: @escaping (Data?) -> Void)
    func fetchActiveFlows(reply: @escaping (Data?) -> Void)
}

/// Callback methods exported by the Snatch Host App to the Network System Extension over XPC.
@objc public protocol SnatchHostXPCProtocol {
    func didReceivePendingFlow(_ jsonData: Data)
    func didResolvePendingFlow(_ pendingID: String, action: String, reason: String)
    func didRecordConnection(_ jsonData: Data)
    func didRecordDNSQuery(_ jsonData: Data)
    func didReceiveTelemetryBatch(_ jsonData: Data)
}
