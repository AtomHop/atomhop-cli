import Darwin
import Foundation
import Network
import NetworkExtension
import Security

@main
enum ProviderMain {
    static func main() {
        guard (try? Identity.current(Names.provider)) != nil else { exit(4) }
        NEProvider.startSystemExtensionMode()
        dispatchMain()
    }
}

private final class SystemFlow: AppFlow {
    let flow: NEAppProxyFlow
    private let lock = NSLock()
    private var writing = true

    init(_ flow: NEAppProxyFlow) { self.flow = flow }

    func open() async throws {
        try await flow.open(withLocalFlowEndpoint: nil)
    }

    func read() async throws -> [Frame]? {
        if let tcp = flow as? NEAppProxyTCPFlow {
            let bytes: Data? = try await withCheckedThrowingContinuation { done in
                tcp.readData { data, error in
                    if let error { done.resume(throwing: error) } else { done.resume(returning: data) }
                }
            }
            guard let bytes, !bytes.isEmpty else { return nil }
            return [Frame(bytes)]
        }
        guard let udp = flow as? NEAppProxyUDPFlow else { throw CaptureError.invalid }
        let (packets, error) = await udp.readDatagrams()
        if let error { throw error }
        return try packets?.map { data, address in
            guard let target = Destination(address) else { throw CaptureError.invalid }
            return Frame(data, from: target)
        }
    }

    func write(_ frame: Frame) async throws {
        if let tcp = flow as? NEAppProxyTCPFlow { try await tcp.write(frame.data) }
        else if let udp = flow as? NEAppProxyUDPFlow, let peer = frame.peer {
            try await udp.writeDatagrams([(frame.data, peer.endpoint)])
        } else { throw CaptureError.invalid }
    }

    private func closeWrite(_ error: Error?) {
        let needed = lock.withLock { let value = writing; writing = false; return value }
        if needed { flow.closeWriteWithError(error) }
    }
    func finishWriting() { closeWrite(nil) }
    func close(_ error: Error?) {
        let failure: Error? = error.map { _ in NSError(domain: NEAppProxyErrorDomain, code: 6) }
        flow.closeReadWithError(failure)
        closeWrite(failure)
    }
}

final class TransparentProvider: NETransparentProxyProvider, NEAppProxyUDPFlowHandling {
    private let lock = NSLock()
    private var lease: Lease?
    private var timer: DispatchSourceTimer?
    private var flows: [UUID: Relay] = [:]

    override func startProxy(options: [String: Any]? = nil, completionHandler: @escaping (Error?) -> Void) {
        do {
            guard let tunnel = protocolConfiguration as? NETunnelProviderProtocol,
                  tunnel.providerBundleIdentifier == Names.provider,
                  let attributes = tunnel.providerConfiguration,
                  let data = options?[Names.key] as? Data,
                  let start = options?["started"] as? NSNumber else { throw CaptureError.denied }
            let policy = try Policy.decode(data)
            guard attributes[Names.key] as? String == policy.session,
                  attributes["uid"] as? UInt32 == policy.uid,
                  attributes["version"] as? Int == Names.version else { throw CaptureError.invalid }
            let fresh = try Lease(policy, start: start.doubleValue, time: now())
            let timer = DispatchSource.makeTimerSource(queue: .global(qos: .userInitiated))
            timer.schedule(deadline: .now() + .milliseconds(250), repeating: .milliseconds(250))
            timer.setEventHandler { [weak self] in self?.sweep(policy.session) }
            try lock.withLock {
                guard lease == nil else { throw CaptureError.conflict }
                lease = fresh
                self.timer = timer
                timer.resume()
            }
            setTunnelNetworkSettings(NetworkRules.settings(trial: policy.trial_seconds != nil)) { error in
                let running = self.lock.withLock { self.lease?.policy.session == policy.session && self.lease?.live(now()) == true }
                guard error == nil, running else {
                    self.dropSession(policy.session)
                    completionHandler(error ?? CaptureError.expired)
                    return
                }
                completionHandler(nil)
            }
        } catch { completionHandler(error) }
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)? = nil) {
        let reply = lock.withLock { lease?.renew(messageData, time: now()) }
        completionHandler?(reply)
    }

    override func stopProxy(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        dropSession(nil)
        completionHandler()
    }

    @discardableResult
    private func dropSession(_ id: String?) -> Bool {
        let pending: [Relay]? = lock.withLock {
            guard let lease, id == nil || lease.policy.session == id else { return nil }
            self.lease = nil
            timer?.cancel()
            timer = nil
            let pending = Array(flows.values)
            flows.removeAll()
            return pending
        }
        pending?.forEach { $0.close(CaptureError.stopped) }
        return pending != nil
    }

    private func sweep(_ session: String) {
        let time = now()
        let snapshot: [Relay]? = lock.withLock {
            guard let lease, lease.policy.session == session, lease.live(time) else { return nil }
            return Array(flows.values)
        }
        if let snapshot { snapshot.forEach { $0.expire(time) } }
        else if dropSession(session) {
            // Clear the rules even when the containing app is gone. Returning
            // false for all new flows is already effective under the lock.
            setTunnelNetworkSettings(nil) { [weak self] _ in self?.cancelProxyWithError(nil) }
        }
    }

    override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        guard let tcp = flow as? NEAppProxyTCPFlow else { return false }
        return accept(tcp, endpoint: tcp.remoteFlowEndpoint, udp: false)
    }

    func handleNewUDPFlow(_ flow: NEAppProxyUDPFlow, initialRemoteFlowEndpoint remoteEndpoint: Network.NWEndpoint) -> Bool {
        accept(flow, endpoint: remoteEndpoint, udp: true)
    }

    private func accept(_ flow: NEAppProxyFlow, endpoint: Network.NWEndpoint, udp: Bool) -> Bool {
        guard let snapshot = lock.withLock({ lease }), snapshot.accepting(now()),
              let target = Destination(endpoint), snapshot.policy.allows(target, udp: udp) else { return false }
        let metadata = flow.metaData
        let id = metadata.sourceAppSigningIdentifier
        guard snapshot.policy.applications.contains(where: { $0.signing_id == id }),
              let audit = metadata.sourceAppAuditToken, audit.count == MemoryLayout<audit_token_t>.size
        else { return false }
        let uid = audit.withUnsafeBytes { audit_token_to_euid($0.loadUnaligned(as: audit_token_t.self)) }
        guard uid == snapshot.policy.uid,
              let team = try? Identity.caller([kSecGuestAttributeAudit as String: audit], id: id),
              id != Names.probe || team == (try? Identity.current(Names.provider))
        else { return false }
        let origin = Origin(uid: uid, signing_id: id, team_id: team)
        guard snapshot.policy.allows(origin) else { return false }

        let adapter = SystemFlow(flow)
        let relay = Relay(adapter, policy: snapshot.policy, udp: udp) { [weak self] id in
            guard let self else { return }
            self.lock.withLock { self.flows[id] = nil }
        }
        let admitted: Bool? = lock.withLock {
            guard lease?.policy.session == snapshot.policy.session, lease?.accepting(now()) == true else { return nil }
            guard flows.count < 512 else { return false }
            flows[relay.id] = relay
            return true
        }
        guard let admitted else { return false }
        if admitted { relay.start(origin, target: target, hostname: flow.remoteHostname) }
        else { adapter.close(CaptureError.unavailable) }
        // Never fall back to a direct connection on a route rejection, broken
        // upstream or resource limit for a selected application.
        return true
    }
}
