// Build with the pinned upstream macOS profile parser, without the app or
// its extension. Input is the output of atomhop bridge-profile.
import Foundation

@main enum ProfileCheck {
    static func main() throws {
        let profile = try CLIProfileLoader.parse(json: FileHandle.standardInput.readDataToEndOfFile())
        let errors = CLIProfileLoader.errors(for: profile)
        let warnings = CLIProfileLoader.warnings(for: profile)
        guard errors.isEmpty && warnings.isEmpty else {
            print("rejected", errors.count, "warnings", warnings.count)
            exit(1)
        }
        if profile.dnsEnabled && profile.proxies.isEmpty {
            precondition(profile.rules.count == 1 && profile.rules.first?["action"] as? String == "DIRECT")
            print("upstream parser accepted desktop routes")
            return
        }
        if profile.dnsEnabled {
            precondition(profile.name == "AtomHop" && profile.proxies.count == 3)
            precondition(profile.proxies.allSatisfy { $0.host == "127.0.0.1" && $0.type == "socks5" && $0.sendDomain })
            precondition(profile.rules.count == 5)
            precondition(profile.rules.last?["processNames"] as? String == "*")
            print("upstream parser accepted desktop routes")
            return
        }
        precondition(!profile.dnsEnabled)
        precondition(profile.name == "AtomHop" && profile.proxies.count == 1)
        let p = profile.proxies[0]
        precondition(p.host == "127.0.0.1" && p.type == "socks5" && p.port >= 1024 && !p.sendDomain)
        precondition(p.username == nil && p.password == nil && profile.defaultProxyId == p.id)
        let rules = profile.rules
        precondition((3...96).contains(rules.count) && rules.count % 3 == 0)
        for (i, rule) in rules.enumerated() {
            precondition(rule["enabled"] as? Bool == true)
            precondition(rule["action"] as? String == (i % 3 == 2 ? p.id : "DIRECT"))
            precondition(rule["processNames"] as? String != "*")
        }
        print("upstream parser accepted \(rules.count) rules")
    }
}
