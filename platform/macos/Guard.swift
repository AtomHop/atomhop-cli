import Foundation
import Darwin

enum Conflict {
    static func processes(_ list: String) -> Bool {
        list.lowercased().split(separator: "\n").contains { entry in
            let path = entry.trimmingCharacters(in: .whitespaces)
            return path.contains("/dihomo.app/") || path.contains("/proxybridge.app/") ||
                ["dihomo", "mihomo", "proxybridge", "proxybridge-cli", "proxybridge_cli",
                 "com.interceptsuite.proxybridge.extension"].contains((path as NSString).lastPathComponent)
        }
    }
    static func extensions(_ list: String) -> Bool {
        list.lowercased().split(separator: "\n").contains { entry in
            (entry.contains("com.interceptsuite.proxybridge.") || entry.contains("com.mplab.dihomo.")) &&
                (entry.contains("*") || entry.contains("activated") || entry.contains("enabled"))
        }
    }
}

// All deadlines use continuous time, including when the laptop is asleep.
enum PipeIO {
    // No input is expected before the activation acknowledgement. EOF,
    // cancellation and any unexpected byte must all abort a pending start.
    static func startupAllowed(_ fd: Int32) -> Bool {
        var descriptor = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        return poll(&descriptor, 1, 0) == 0
    }
    static func send(_ file: Int32, _ byte: UInt8) throws {
        var value = byte
        guard Darwin.write(file, &value, 1) == 1 else { throw CaptureError.stopped }
    }
    static func byte(_ file: Int32, before limit: Double) throws -> UInt8 {
        var item = pollfd(fd: file, events: Int16(POLLIN), revents: 0)
        while now() < limit {
            let ms = Int32(max(1, min(250, (limit - now()) * 1000)))
            let count = poll(&item, 1, ms)
            if count < 0 && errno != EINTR { throw CaptureError.stopped }
            if count > 0 {
                var value: UInt8 = 0
                guard Darwin.read(file, &value, 1) == 1 else { throw CaptureError.stopped }
                guard now() < limit else { throw CaptureError.expired }
                return value
            }
        }
        throw CaptureError.expired
    }
    static func line(_ limit: Int = 16384) throws -> Data {
        let end = now() + 4
        var bytes = Data()
        while bytes.count < limit {
            let next = try byte(STDIN_FILENO, before: end)
            if next == 10 { return bytes }
            bytes.append(next)
        }
        throw CaptureError.invalid
    }
    static func wait(_ file: Int32, before deadline: Double) async throws -> UInt8 {
        try await withCheckedThrowingContinuation { done in
            DispatchQueue.global().async {
                done.resume(with: Result { try byte(file, before: deadline) })
            }
        }
    }
}

struct Session: Codable, Equatable {
    let uuid: String
    let uid: UInt32
    let start: Double
    let trial: Int?

    init(_ policy: Policy) {
        uuid = policy.session
        uid = policy.uid
        start = now()
        trial = policy.trial_seconds
    }
    var deadline: Double { trial.map { start + Double($0) } ?? .infinity }
    var marker: [String: Any] { [Names.key: uuid, "uid": uid, "version": Names.version] }

    static func owner(_ fields: [String: Any]?, provider: String?, label: String?) -> String? {
        guard provider == Names.provider, label == Names.profile, let fields, fields.count == 3,
              fields["version"] as? Int == Names.version,
              fields["uid"] as? UInt32 == geteuid(),
              let uuid = fields[Names.key] as? String, UUID(uuidString: uuid) != nil
        else { return nil }
        return uuid
    }

    func verify() throws {
        guard UUID(uuidString: uuid) != nil, uid == geteuid(), uid != 0,
              trial.map({ (10...120).contains($0) }) ?? true,
              start.isFinite, start > 0, now() >= start, now() < min(start + 6, deadline)
        else { throw CaptureError.invalid }
    }
}

// This process never receives an upstream credential, the flow key or the
// selected applications. An EOF, stalled parent or hard trial deadline causes
// it to independently reload preferences and remove this exact session.
enum Reaper {
    static func run(rollback: @escaping (String) async throws -> Void) async throws {
        let session = try JSONDecoder().decode(Session.self, from: PipeIO.line(1024))
        try session.verify()
        try PipeIO.send(STDOUT_FILENO, 71) // G, ready before the first mutation
        var window = session.start + 30
        do {
            while true {
                switch try await PipeIO.wait(STDIN_FILENO, before: min(window, session.deadline)) {
                case 80: window = now() + 6
                case 67:
                    try PipeIO.send(STDOUT_FILENO, 67)
                    return
                default: throw CaptureError.invalid
                }
            }
        } catch {
            // The provider lease stops routing first. Allow for an in-flight
            // preferences save and repeat the exact-ID read even after success.
            DispatchQueue.global().asyncAfter(deadline: .now() + 16) { _exit(5) }
            var clean = false
            for delay in [0, 300, 700, 1500, 3000, 4000] {
                try await Task.sleep(for: .milliseconds(delay))
                do { try await rollback(session.uuid); clean = true }
                catch { clean = false }
            }
            guard clean else { throw CaptureError.unavailable }
        }
    }
}

final class Watchdog {
    private let child = Process()
    private let input = Pipe()
    private let output = Pipe()
    private var active = false

    func arm(_ session: Session, executable: URL) async throws {
        child.executableURL = executable
        child.arguments = ["--capture-host", "guard"]
        child.standardInput = input
        child.standardOutput = output
        child.standardError = FileHandle.standardError
        try child.run()
        try input.fileHandleForWriting.write(contentsOf: JSONEncoder().encode(session) + Data([10]))
        guard try await PipeIO.wait(output.fileHandleForReading.fileDescriptor, before: now() + 4) == 71
        else { throw CaptureError.unavailable }
        active = true
    }
    func pulse() throws {
        guard active, child.isRunning else { throw CaptureError.stopped }
        try PipeIO.send(input.fileHandleForWriting.fileDescriptor, 80)
    }
    func disarm() async throws {
        guard active else { return }
        try PipeIO.send(input.fileHandleForWriting.fileDescriptor, 67)
        guard try await PipeIO.wait(output.fileHandleForReading.fileDescriptor, before: now() + 2) == 67
        else { throw CaptureError.unavailable }
        active = false
        try input.fileHandleForWriting.close()
    }
    func trip() { try? input.fileHandleForWriting.close() }
}
