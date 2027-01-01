import Foundation
import CryptoKit
import Darwin

enum CaptureError: Error {
    case invalid, denied, conflict, unavailable, expired, badPeer, stopped
}

enum Names {
    static let host = "io.atomhop.capture"
    static let provider = "io.atomhop.capture.extension"
    static let probe = "io.atomhop.capture.probe"
    static let profile = "AtomHop Capture"
    static let key = "io.atomhop.capture.session.v1"
    static let version = 1
    static let build = "2"
    static let testHosts: Set<String> = ["192.0.2.76", "2001:db8::76"]
}

func now() -> Double {
    var scale = mach_timebase_info_data_t()
    mach_timebase_info(&scale)
    return Double(mach_continuous_time()) * Double(scale.numer) / Double(scale.denom) / 1e9
}

func randomBytes(_ count: Int) -> Data {
    var generator = SystemRandomNumberGenerator()
    return Data((0..<count).map { _ in UInt8.random(in: .min ... .max, using: &generator) })
}

struct Selector: Codable {
    let signing_id: String
    let team_id: String?

    static func validTeam(_ value: String) -> Bool {
        value.utf8.count == 10 && value.utf8.allSatisfy { (65...90).contains($0) || (48...57).contains($0) }
    }

    func valid(trial: Bool) -> Bool {
        if let team_id, !Self.validTeam(team_id) { return false }
        if trial { return signing_id == Names.probe }
        let lower = signing_id.lowercased()
        let parts = lower.components(separatedBy: ".")
        return signing_id.utf8.count <= 255 && parts.count >= 2 && !parts.contains("")
            && signing_id.utf8.allSatisfy { (65...90).contains($0) || (97...122).contains($0)
                || (48...57).contains($0) || $0 == 45 || $0 == 46 }
            && !["io.atomhop.", "com.apple.", "com.openai.", "com.interceptsuite.",
                 "com.mplab.dihomo"].contains(where: lower.hasPrefix)
            && !["ssh", "sshd", "dihomo", "proxybridge", "mihomo", "atomhop"].contains(parts.last ?? "")
    }
}

struct Origin: Codable {
    let uid: UInt32
    let signing_id: String
    let team_id: String
}

// A session is sent through inherited pipes and startTunnel(options:) only.
// The preference contains only its public, random session ID.
struct Policy: Codable {
    let version: Int
    let session: String
    let uid: UInt32
    let port: UInt16
    let key: Data
    let applications: [Selector]
    let trial_seconds: Int?

    static func decode(_ data: Data) throws -> Policy {
        guard data.count <= 16384 else { throw CaptureError.invalid }
        let value = try JSONDecoder().decode(Policy.self, from: data)
        let trial = value.trial_seconds != nil
        guard value.version == Names.version, value.uid > 0, value.port != 0, value.key.count == 32,
              UUID(uuidString: value.session) != nil,
              (1...32).contains(value.applications.count),
              Set(value.applications.map(\.signing_id)).count == value.applications.count,
              value.applications.allSatisfy({ $0.valid(trial: trial) }),
              !trial || (value.applications.count == 1 && (10...120).contains(value.trial_seconds ?? 0))
        else { throw CaptureError.invalid }
        return value
    }

    func allows(_ source: Origin) -> Bool {
        source.uid == uid && Selector.validTeam(source.team_id)
            && applications.contains { $0.signing_id == source.signing_id
                && ($0.team_id == nil || $0.team_id == source.team_id) }
    }

    func allows(_ target: Destination, udp: Bool) -> Bool {
        guard target.allowed else { return false }
        if trial_seconds == nil { return true }
        return Names.testHosts.contains(target.host) && target.port == (udp ? 53535 : 443)
    }

    func tag(_ bytes: Data) -> Data {
        Data(HMAC<SHA256>.authenticationCode(for: bytes, using: SymmetricKey(data: key)))
    }
    func verifies(_ bytes: Data, _ tag: Data) -> Bool {
        HMAC<SHA256>.isValidAuthenticationCode(tag, authenticating: bytes, using: SymmetricKey(data: key))
    }

    func heartbeat(_ sequence: UInt64, reply: Bool) -> Data {
        var bytes = Data([reply ? 65 : 72])
        withUnsafeBytes(of: sequence.bigEndian) { bytes.append(contentsOf: $0) }
        return bytes + tag(bytes)
    }
    func check(_ bytes: Data, reply: Bool) -> UInt64? {
        guard bytes.count == 41, bytes.first == (reply ? 65 : 72),
              verifies(bytes.prefix(9), bytes.suffix(32)) else { return nil }
        return bytes.dropFirst().prefix(8).reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
    }
}

struct Destination: Hashable {
    let host: String
    let port: UInt16

    var allowed: Bool {
        guard port != 0, port != 22, host.utf8.count <= 45,
              !host.utf8.contains(0) else { return false }
        var v4 = in_addr()
        if inet_pton(AF_INET, host, &v4) == 1 {
            return withUnsafeBytes(of: v4) { Self.allowedV4(Array($0)) }
        }
        var v6 = in6_addr()
        guard inet_pton(AF_INET6, host, &v6) == 1 else { return false }
        let bytes = withUnsafeBytes(of: v6) { Array($0) }
        if bytes.prefix(10).allSatisfy({ $0 == 0 }) && bytes[10] == 255 && bytes[11] == 255 {
            return Self.allowedV4(Array(bytes.suffix(4)))
        }
        return !(bytes.prefix(15).allSatisfy { $0 == 0 } && bytes[15] <= 1)
            && bytes[0] != 255 && !(bytes[0] == 254 && (bytes[1] & 192) == 128)
    }
    private static func allowedV4(_ bytes: [UInt8]) -> Bool {
        bytes[0] != 0 && bytes[0] != 127 && !(bytes[0] == 169 && bytes[1] == 254)
            && !(224...239).contains(bytes[0]) && !bytes.allSatisfy { $0 == 255 }
    }
}

// Access under the provider's lock. A late or replayed heartbeat cannot revive
// an expired lease. Continuous time also advances while the machine sleeps.
struct Lease {
    let policy: Policy
    let deadline: Double
    private var last: Double
    private(set) var sequence: UInt64 = 0
    init(_ policy: Policy, start: Double, time: Double) throws {
        guard start.isFinite, start > 0, start <= time, time - start < 30 else { throw CaptureError.expired }
        self.policy = policy
        deadline = policy.trial_seconds.map { start + Double($0) } ?? .infinity
        last = time
        guard time < deadline else { throw CaptureError.expired }
    }
    func live(_ time: Double) -> Bool {
        time >= last && time < deadline && time - last < 6
    }
    func accepting(_ time: Double) -> Bool { sequence > 0 && live(time) }
    mutating func renew(_ bytes: Data, time: Double) -> Data? {
        guard live(time), let next = policy.check(bytes, reply: false), next > sequence else { return nil }
        sequence = next
        last = time
        return policy.heartbeat(next, reply: true)
    }
}
