// Standalone test peer. Never link NetworkExtension or SystemExtensions.
import Foundation
import Darwin

func require(_ condition: Bool) throws {
    if !condition { throw CaptureError.invalid }
}

func checks() throws {
    let parent = Pipe()
    let fd = parent.fileHandleForReading.fileDescriptor
    try require(PipeIO.startupAllowed(fd))
    try parent.fileHandleForWriting.write(contentsOf: Data([88]))
    try require(!PipeIO.startupAllowed(fd))
    _ = try parent.fileHandleForReading.read(upToCount: 1)
    try parent.fileHandleForWriting.close()
    try require(!PipeIO.startupAllowed(fd))
    let own = "org.example.test"
    let team = "ABCDEFGHIJ"
    let app = Selector(signing_id: own, team_id: team)
    let policy = Policy(version: 1, session: UUID().uuidString, uid: geteuid(), port: 28001,
                        key: randomBytes(32), applications: [app], trial_seconds: nil)
    let data = try JSONEncoder().encode(policy)
    _ = try Policy.decode(data)
    var fields = try JSONSerialization.jsonObject(with: data) as! [String: Any]
    for (name, bad) in [("version", 2 as Any), ("port", 0), ("uid", 0), ("trial_seconds", 30),
                        ("applications", []), ("key", "aA=="), ("session", "short")] {
        var changed = fields
        changed[name] = bad
        try require((try? Policy.decode(JSONSerialization.data(withJSONObject: changed))) == nil)
    }
    for id in ["", "org.*", "com.openai.codex", "io.atomhop.cli", "org.test.ssh", "COM.APPLE.test",
               "com.interceptsuite.ProxyBridge", "com.mplab.dihomo", "org.test\n", "org..test", "org.test/"] {
        try require(!Selector(signing_id: id, team_id: nil).valid(trial: false))
    }
    try require(policy.allows(Origin(uid: geteuid(), signing_id: own, team_id: team)))
    for origin in [Origin(uid: geteuid() + 1, signing_id: own, team_id: team),
                   Origin(uid: geteuid(), signing_id: own + ".x", team_id: team),
                   Origin(uid: geteuid(), signing_id: own, team_id: "0123456789")] {
        try require(!policy.allows(origin))
    }
    for host in ["127.0.0.1", "127.0.0.2", "0.0.0.0", "::1", "::", "::ffff:127.0.0.1",
                 "fe80::1", "169.254.169.254", "224.0.0.1", "ff02::1", "host.invalid", "127.1",
                 "192.0.2.1\0.bad"] {
        try require(!policy.allows(Destination(host: host, port: 443), udp: false))
    }
    try require(!Destination(host: "192.0.2.76", port: 22).allowed)
    fields["applications"] = [["signing_id": Names.probe]]
    fields["trial_seconds"] = 10
    let trial = try Policy.decode(JSONSerialization.data(withJSONObject: fields))
    for address in Names.testHosts {
        try require(trial.allows(Destination(host: address, port: 443), udp: false))
        try require(trial.allows(Destination(host: address, port: 53535), udp: true))
        try require(!trial.allows(Destination(host: address, port: 443), udp: true))
    }
    try require(!trial.allows(Destination(host: "192.0.2.77", port: 443), udp: false))
    var lease = try Lease(trial, start: 42, time: 42)
    try require(!lease.accepting(42))
    let pulse = trial.heartbeat(1, reply: false)
    let reply = lease.renew(pulse, time: 43)!
    try require(lease.accepting(43) && trial.check(reply, reply: true) == 1)
    try require(lease.renew(pulse, time: 44) == nil)
    try require(lease.renew(reply, time: 44) == nil)
    var changed = trial.heartbeat(2, reply: false)
    changed[25] ^= 1
    try require(lease.renew(changed, time: 45) == nil)
    try require(lease.accepting(48.999) && !lease.accepting(49))
    try require(lease.renew(trial.heartbeat(2, reply: false), time: 49) == nil)
    lease = try Lease(trial, start: 42, time: 46)
    try require(lease.renew(pulse, time: 51) != nil)
    try require(lease.accepting(51.999) && !lease.accepting(52))
    try require((try? Lease(trial, start: 42, time: 52)) == nil)
    let session = Session(trial)
    try session.verify()
    try require(Session.owner(session.marker, provider: Names.provider, label: Names.profile) == trial.session)
    try require(Session.owner(session.marker, provider: "org.unrelated", label: Names.profile) == nil)
    try require(Session.owner(session.marker, provider: Names.provider, label: "another app") == nil)
    var stale = session.marker
    stale["uid"] = geteuid() + 1
    try require(Session.owner(stale, provider: Names.provider, label: Names.profile) == nil)
    try require(Conflict.processes("test\n/Applications/dihomo.app/Contents/MacOS/dihomo\n"))
    try require(Conflict.processes("/Applications/ProxyBridge.app/Contents/MacOS/ProxyBridge"))
    try require(Conflict.extensions("* * TEAM com.interceptsuite.ProxyBridge.extension [activated enabled]"))
    try require(!Conflict.extensions("* * TEAM io.atomhop.capture.extension [activated enabled]"))
    try require(!Conflict.processes("atomhop\n/Applications/MyApp.app/Contents/MacOS/MyApp"))
    print("Swift identity, exclusions, scope, lease, heartbeat replay and ownership checks passed")
}

// The application end is supplied over a private AF_UNIX socket pair.
final class SocketFlow: AppFlow, Sendable {
    let udp: Bool
    init(udp: Bool) { self.udp = udp }
    func open() async throws { try PipeIO.send(STDOUT_FILENO, 0) }
    private func receive(_ count: Int, exact: Bool = true) throws -> Data {
        var bytes = [UInt8](repeating: 0, count: count)
        var received = 0
        while received < count {
            let n = bytes.withUnsafeMutableBytes { pointer in
                Darwin.read(STDIN_FILENO, pointer.baseAddress!.advanced(by: received), count - received)
            }
            if n <= 0 {
                if n == 0 && !exact { break }
                throw CaptureError.stopped
            }
            received += n
            if !exact { break }
        }
        return Data(bytes.prefix(received))
    }
    private func readFrames() throws -> [Frame]? {
        if !udp {
            let bytes = try receive(16384, exact: false)
            return bytes.isEmpty ? nil : [Frame(bytes)]
        }
        let length = Int(try receive(1)[0])
        guard let name = String(data: try receive(length), encoding: .utf8) else { throw CaptureError.invalid }
        let info = try receive(4)
        let port = UInt16(info[0]) << 8 | UInt16(info[1])
        let bytes = try receive(Int(info[2]) << 8 | Int(info[3]))
        return [Frame(bytes, from: Destination(host: name, port: port))]
    }
    func read() async throws -> [Frame]? {
        try await withCheckedThrowingContinuation { done in
            DispatchQueue.global().async { done.resume(with: Result { try self.readFrames() }) }
        }
    }
    func write(_ frame: Frame) async throws {
        var head = Data()
        if let peer = frame.peer {
            head.append(UInt8(peer.host.utf8.count))
            head.append(contentsOf: peer.host.utf8)
            head.append(contentsOf: [UInt8(peer.port >> 8), UInt8(truncatingIfNeeded: peer.port),
                                     UInt8(frame.data.count >> 8), UInt8(truncatingIfNeeded: frame.data.count)])
        }
        try FileHandle.standardOutput.write(contentsOf: head + frame.data)
    }
    func finishWriting() { shutdown(STDOUT_FILENO, SHUT_WR) }
    func close(_ error: Error?) { shutdown(STDIN_FILENO, SHUT_RDWR) }
}

@main
enum FlowFixture {
    static func main() async {
        signal(SIGPIPE, SIG_IGN)
        guard geteuid() != 0, ProcessInfo.processInfo.environment["ATOMHOP_LOOPBACK_LAB"] == "1",
              CommandLine.arguments.count > 1 else { exit(2) }
        do {
            let task = CommandLine.arguments[1]
            if task == "units" { try checks(); return }
            if task == "time" { print(now()); return }
            if task == "reaper" {
                try await Reaper.run { uuid in
                    let file = URL(fileURLWithPath: "session-" + uuid)
                    let before = try? String(contentsOf: file, encoding: .utf8)
                    if before == uuid { try "clean".write(to: file, atomically: true, encoding: .utf8) }
                }
                return
            }
            guard ["tcp", "udp"].contains(task), CommandLine.arguments.count == 4 else { exit(2) }
            let policy = try Policy.decode(PipeIO.line())
            guard policy.uid == geteuid(), policy.applications.count == 1,
                  policy.applications[0].signing_id == "org.example.flow" else { exit(3) }
            let udp = task == "udp"
            let flow = SocketFlow(udp: udp)
            let target = Destination(host: CommandLine.arguments[2], port: udp ? 53 : 443)
            let origin = Origin(uid: geteuid(), signing_id: "org.example.flow", team_id: "ABCDEFGHIJ")
            let relay = Relay(flow, policy: policy, udp: udp) { _ in exit(0) }
            relay.start(origin, target: target, hostname: CommandLine.arguments[3])
            try await Task.sleep(for: .seconds(15))
            relay.close(CaptureError.expired)
            exit(9)
        } catch { exit(7) }
    }
}
