import Foundation
import os.log

final class ExtensionClient: NSObject, SnatchHostXPCProtocol {
    private let logger = Logger(subsystem: SharedConstants.appBundleID, category: "xpc-client")
    private let queue = DispatchQueue(label: "dev.drcmda.snatch.xpcclient")
    private var connection: NSXPCConnection?
    private var reconnectScheduled = false
    private var reconnectAttempt = 0

    /// Exponential reconnect delay: 3s, 6s, 12s, 24s, 48s, then capped at 60s.
    /// Without backoff, a machine with no extension activated retries every 3s forever.
    static func reconnectDelaySeconds(attempt: Int) -> TimeInterval {
        min(3.0 * pow(2.0, Double(max(0, attempt))), 60.0)
    }

    var onConnectionStateChanged: ((Bool) -> Void)?
    var onPendingFlowReceived: ((PendingFlow) -> Void)?
    var onPendingFlowResolved: ((String, String, String) -> Void)?
    var onConnectionRecorded: ((ConnectionEvent) -> Void)?
    var onDNSRecorded: ((DNSLogEntry) -> Void)?
    var onTelemetryBatchReceived: ((TelemetryBatch) -> Void)?

    func connect() {
        queue.async { [weak self] in
            self?.reconnectAttempt = 0
            self?.connectLocked()
        }
    }

    /// Forces an immediate reconnect attempt (resetting exponential backoff) when
    /// the user re-enables a provider after both providers were turned off.
    func reconnectIfNeeded() {
        queue.async { [weak self] in
            guard let self, self.connection == nil else { return }
            self.reconnectAttempt = 0
            self.connectLocked()
        }
    }

    func disconnect() {
        queue.async { [weak self] in
            self?.connection?.invalidate()
            self?.connection = nil
            self?.notifyConnected(false)
        }
    }

    private func connectLocked() {
        connection?.invalidate()

        let conn = NSXPCConnection(machServiceName: SharedConstants.machServiceName, options: .privileged)
        conn.remoteObjectInterface = NSXPCInterface(with: SnatchExtensionXPCProtocol.self)
        conn.exportedInterface = NSXPCInterface(with: SnatchHostXPCProtocol.self)
        conn.exportedObject = self

        conn.invalidationHandler = { [weak self] in
            self?.queue.async {
                if self?.connection === conn {
                    self?.connection = nil
                }
                self?.notifyConnected(false)
                self?.scheduleReconnect()
            }
        }
        conn.interruptionHandler = { [weak self] in
            self?.logger.warning("XPC connection to System Extension interrupted")
            self?.queue.async {
                if self?.connection === conn {
                    self?.connection?.invalidate()
                    self?.connection = nil
                }
                self?.notifyConnected(false)
                self?.scheduleReconnect()
            }
        }

        self.connection = conn
        conn.resume()

        let proxy = conn.remoteObjectProxyWithErrorHandler { [weak self] error in
            self?.logger.debug("XPC register failed (extension may not be active yet): \(error.localizedDescription, privacy: .public)")
            self?.queue.async {
                if self?.connection === conn {
                    self?.connection?.invalidate()
                    self?.connection = nil
                }
                self?.notifyConnected(false)
                self?.scheduleReconnect()
            }
        } as? SnatchExtensionXPCProtocol

        proxy?.registerHost { [weak self] ok in
            self?.logger.info("Registered with System Extension: \(ok)")
            if ok {
                self?.queue.async { self?.reconnectAttempt = 0 }
            }
            self?.notifyConnected(ok)
        }
    }

    private func scheduleReconnect() {
        guard !reconnectScheduled else { return }
        reconnectScheduled = true
        let delay = Self.reconnectDelaySeconds(attempt: reconnectAttempt)
        reconnectAttempt += 1
        queue.asyncAfter(deadline: .now() + delay) { [weak self] in
            guard let self else { return }
            self.reconnectScheduled = false
            guard self.connection == nil else { return }
            self.connectLocked()
        }
    }

    private func notifyConnected(_ connected: Bool) {
        if let cb = onConnectionStateChanged {
            DispatchQueue.main.async { cb(connected) }
        }
    }

    private func proxy() -> SnatchExtensionXPCProtocol? {
        connection?.remoteObjectProxyWithErrorHandler { [weak self] error in
            self?.logger.error("Extension XPC call failed: \(error.localizedDescription, privacy: .public)")
        } as? SnatchExtensionXPCProtocol
    }

    // MARK: - Host -> Extension Calls

    func pushConfig(_ config: SnatchConfig, completion: ((Bool) -> Void)? = nil) {
        guard let data = try? JSONCodec.makeEncoder().encode(config) else {
            completion?(false)
            return
        }
        queue.async { [weak self] in
            self?.proxy()?.updateConfig(data) { ok in
                completion?(ok)
            }
        }
    }

    func pushRules(_ rules: [FirewallRule], completion: ((Bool) -> Void)? = nil) {
        guard let data = try? JSONCodec.makeEncoder().encode(rules) else {
            completion?(false)
            return
        }
        queue.async { [weak self] in
            self?.proxy()?.updateRules(data) { ok in
                completion?(ok)
            }
        }
    }

    func pushSubscribedBlocklist(_ data: Data, completion: ((Bool) -> Void)? = nil) {
        queue.async { [weak self] in
            self?.proxy()?.updateSubscribedBlocklist(data) { ok in
                completion?(ok)
            }
        }
    }

    func pushTailscaleDNS(_ snapshot: TailscaleMagicDNSSnapshot, completion: ((Bool) -> Void)? = nil) {
        guard let data = try? JSONCodec.makeEncoder().encode(snapshot) else {
            completion?(false)
            return
        }
        queue.async { [weak self] in
            self?.proxy()?.updateTailscaleDNS(data) { ok in
                completion?(ok)
            }
        }
    }

    func pushAgentConnected(_ connected: Bool, completion: ((Bool) -> Void)? = nil) {
        queue.async { [weak self] in
            self?.proxy()?.setAgentConnected(connected) { ok in
                completion?(ok)
            }
        }
    }

    func pushControlPlaneIdentity(_ identity: ControlPlaneIdentity, completion: ((Bool) -> Void)? = nil) {
        guard let data = try? JSONCodec.makeEncoder().encode(identity) else {
            completion?(false)
            return
        }
        queue.async { [weak self] in
            self?.proxy()?.setControlPlaneIdentity(data) { ok in
                completion?(ok)
            }
        }
    }

    func sendDecision(_ decision: FlowDecision, completion: ((Bool) -> Void)? = nil) {
        guard let data = try? JSONCodec.makeEncoder().encode(decision) else {
            completion?(false)
            return
        }
        queue.async { [weak self] in
            // Complete promptly when disconnected: previously a nil proxy meant
            // the completion was silently dropped and callers blocked on a
            // full timeout (2s per decision, 40s for a dead-XPC batch of 20).
            guard let proxy = self?.proxy() else {
                completion?(false)
                return
            }
            proxy.submitDecision(data) { ok in
                completion?(ok)
            }
        }
    }

    func fetchStats(completion: @escaping (ExtensionStatsSnapshot?) -> Void) {
        queue.async { [weak self] in
            guard let p = self?.proxy() else {
                completion(nil)
                return
            }
            p.fetchStats { data in
                guard let data,
                      let snap = try? JSONCodec.makeDecoder().decode(ExtensionStatsSnapshot.self, from: data) else {
                    completion(nil)
                    return
                }
                completion(snap)
            }
        }
    }

    func fetchSnapshot(completion: @escaping (ExtensionSnapshot?) -> Void) {
        queue.async { [weak self] in
            guard let p = self?.proxy() else {
                completion(nil)
                return
            }
            p.fetchSnapshot { data in
                guard let data,
                      let snap = try? JSONCodec.makeDecoder().decode(ExtensionSnapshot.self, from: data) else {
                    completion(nil)
                    return
                }
                completion(snap)
            }
        }
    }

    func fetchActiveFlows(completion: @escaping ([ActiveFlowSnapshot]) -> Void) {
        queue.async { [weak self] in
            guard let p = self?.proxy() else {
                completion([])
                return
            }
            p.fetchActiveFlows { data in
                guard let data,
                      let flows = try? JSONCodec.makeDecoder().decode([ActiveFlowSnapshot].self, from: data) else {
                    completion([])
                    return
                }
                completion(flows)
            }
        }
    }

    // MARK: - SnatchHostXPCProtocol (Extension -> Host Callbacks)

    func didReceivePendingFlow(_ jsonData: Data) {
        guard let pending = try? JSONCodec.makeDecoder().decode(PendingFlow.self, from: jsonData) else { return }
        DispatchQueue.main.async { [weak self] in
            self?.onPendingFlowReceived?(pending)
        }
    }

    func didResolvePendingFlow(_ pendingID: String, action: String, reason: String) {
        DispatchQueue.main.async { [weak self] in
            self?.onPendingFlowResolved?(pendingID, action, reason)
        }
    }

    func didRecordConnection(_ jsonData: Data) {
        guard let event = try? JSONCodec.makeDecoder().decode(ConnectionEvent.self, from: jsonData) else { return }
        DispatchQueue.main.async { [weak self] in
            self?.onConnectionRecorded?(event)
        }
    }

    func didRecordDNSQuery(_ jsonData: Data) {
        guard let entry = try? JSONCodec.makeDecoder().decode(DNSLogEntry.self, from: jsonData) else { return }
        DispatchQueue.main.async { [weak self] in
            self?.onDNSRecorded?(entry)
        }
    }

    func didReceiveTelemetryBatch(_ jsonData: Data) {
        guard let batch = try? JSONCodec.makeDecoder().decode(TelemetryBatch.self, from: jsonData) else { return }
        onTelemetryBatchReceived?(batch)
    }
}
