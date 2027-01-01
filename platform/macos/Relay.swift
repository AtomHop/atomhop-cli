import Foundation
import Network

// The test harness supplies a socket pair at this seam. The extension supplies
// an NEAppProxyFlow. Both exercise the same authentication, framing and pumps.
struct Frame {
    let data: Data
    let peer: Destination?
    init(_ bytes: Data, from peer: Destination? = nil) { data = bytes; self.peer = peer }
}

protocol AppFlow: AnyObject {
    func open() async throws
    func read() async throws -> [Frame]?
    func write(_ frame: Frame) async throws
    func finishWriting()
    func close(_ error: Error?)
}

private struct Header: Encodable {
    let version: Int
    let uid: UInt32
    let signing_id: String
    let team_id: String
    let host: String
    let port: UInt16
    let udp: Bool
    let hostname: String?
}

private extension Data {
    mutating func appendShort(_ value: UInt16) {
        append(UInt8(value >> 8))
        append(UInt8(truncatingIfNeeded: value))
    }
}

private final class Wire {
    private let connection: NWConnection
    private let policy: Policy
    private var eof = false

    init(_ policy: Policy) {
        self.policy = policy
        let options = NWProtocolTCP.Options()
        options.noDelay = true
        let parameters = NWParameters(tls: nil, tcp: options)
        parameters.requiredInterfaceType = .loopback
        parameters.preferNoProxies = true
        connection = NWConnection(host: .ipv4(.loopback), port: .init(rawValue: policy.port)!, using: parameters)
    }

    func close() { connection.cancel() }

    func send(_ bytes: Data?) async throws {
        try await withCheckedThrowingContinuation { (done: CheckedContinuation<Void, Error>) in
            connection.send(content: bytes, contentContext: bytes == nil ? .finalMessage : .defaultMessage,
                            isComplete: true, completion: .contentProcessed { error in
                if let error { done.resume(throwing: error) } else { done.resume() }
            })
        }
    }

    func receive(_ limit: Int) async throws -> Data? {
        if eof { return nil }
        let received: (Data?, Bool) = try await withCheckedThrowingContinuation { done in
            connection.receive(minimumIncompleteLength: 1, maximumLength: limit) { data, _, end, error in
                if let error { done.resume(throwing: error); return }
                if let data, !data.isEmpty { done.resume(returning: (data, end)) }
                else if end { done.resume(returning: (nil, true)) }
                else { done.resume(throwing: CaptureError.invalid) }
            }
        }
        eof = received.1
        return received.0
    }

    private func exact(_ count: Int) async throws -> Data {
        var data = Data()
        while data.count < count {
            guard let part = try await receive(count - data.count) else { throw CaptureError.stopped }
            data += part
        }
        return data
    }

    func start(_ source: Origin, _ target: Destination, _ udp: Bool, _ hostname: String?) async throws {
        guard policy.allows(source), policy.allows(target, udp: udp) else { throw CaptureError.denied }
        connection.start(queue: .global(qos: .userInitiated))
        let random = randomBytes(32)
        try await send(random)
        let challenge = try await exact(64)
        let transcript = random + challenge.prefix(32)
        guard policy.verifies(Data([83]) + transcript, challenge.suffix(32)) else {
            throw CaptureError.badPeer
        }
        let details = Header(version: Names.version, uid: source.uid, signing_id: source.signing_id,
                             team_id: source.team_id, host: target.host, port: target.port,
                             udp: udp, hostname: hostname.flatMap { $0.utf8.count <= 255 ? $0 : nil })
        let header = try JSONEncoder().encode(details)
        guard header.count <= 2048 else { throw CaptureError.invalid }
        var frame = Data()
        frame.appendShort(UInt16(header.count))
        frame += header
        frame += policy.tag(Data([67]) + transcript + header)
        try await send(frame)
        guard try await exact(1) == Data([0]) else { throw CaptureError.denied }
    }

    func sendPacket(_ frame: Frame) async throws {
        guard let peer = frame.peer, policy.allows(peer, udp: true),
              frame.data.count <= 65507 else { throw CaptureError.invalid }
        var data = Data([UInt8(peer.host.utf8.count)])
        data.append(contentsOf: peer.host.utf8)
        data.appendShort(peer.port)
        data.appendShort(UInt16(frame.data.count))
        data += frame.data
        try await send(data)
    }

    func packet() async throws -> Frame {
        let count = Int(try await exact(1)[0])
        guard (1...45).contains(count), let host = String(data: try await exact(count), encoding: .utf8)
        else { throw CaptureError.invalid }
        let lengths = try await exact(4)
        let peer = Destination(host: host, port: UInt16(lengths[0]) << 8 | UInt16(lengths[1]))
        let size = Int(lengths[2]) << 8 | Int(lengths[3])
        guard policy.allows(peer, udp: true), size <= 65507 else { throw CaptureError.invalid }
        return Frame(try await exact(size), from: peer)
    }
}

final class Relay: @unchecked Sendable {
    let id = UUID()
    private let flow: AppFlow
    private let wire: Wire
    private let udp: Bool
    private let lock = NSLock()
    private var ended = false
    private var established = false
    private var last = now()
    private let release: (UUID) -> Void

    init(_ flow: AppFlow, policy: Policy, udp: Bool, release: @escaping (UUID) -> Void) {
        self.flow = flow
        self.wire = Wire(policy)
        self.udp = udp
        self.release = release
    }

    func start(_ source: Origin, target: Destination, hostname: String?) {
        Task {
            do {
                try await wire.start(source, target, udp, hostname)
                guard !lock.withLock({ ended }) else { return }
                try await flow.open()
                lock.withLock { established = true; last = now() }
                try await withThrowingTaskGroup(of: Void.self) { group in
                    group.addTask { try await self.upload() }
                    group.addTask { try await self.download() }
                    do {
                        while try await group.next() != nil {
                            if self.udp { self.close(); break }
                        }
                    } catch {
                        self.close(error)
                        throw error
                    }
                }
                close()
            } catch { close(error) }
        }
    }

    func expire(_ time: Double) {
        let due = lock.withLock { time - last >= (established ? (udp ? 90 : 3600) : 16) }
        if due { close(CaptureError.expired) }
    }

    func close(_ error: Error? = nil) {
        let first = lock.withLock { let previous = ended; ended = true; return !previous }
        if first {
            wire.close()
            flow.close(error)
            release(id)
        }
    }

    private func upload() async throws {
        while let frames = try await flow.read(), !frames.isEmpty {
            for frame in frames {
                if udp { try await wire.sendPacket(frame) } else { try await wire.send(frame.data) }
                lock.withLock { last = now() }
            }
        }
        if !udp { try await wire.send(nil) } // FIN without dropping the other direction.
    }

    private func download() async throws {
        while true {
            let frame: Frame
            if udp { frame = try await wire.packet() }
            else if let bytes = try await wire.receive(65536) { frame = Frame(bytes) }
            else { flow.finishWriting(); return }
            try await flow.write(frame)
            lock.withLock { last = now() }
        }
    }
}
