// Read the framework's in-memory rule objects. No extension manager, provider,
// activation, configuration save or network connection exists in this target.
import Foundation
import Network
import NetworkExtension
import Darwin

@main
enum RulesFixture {
    static func main() {
        precondition(ProcessInfo.processInfo.environment["ATOMHOP_LOOPBACK_LAB"] == "1")
        precondition(geteuid() != 0)
        for trial in [true, false] {
            let settings = NetworkRules.settings(trial: trial)
            precondition(settings.dnsSettings == nil && settings.proxySettings == nil)
            let included = settings.includedNetworkRules!
            let excluded = settings.excludedNetworkRules!
            precondition(included.count == (trial ? 4 : 2) && excluded.count == 6)
            var combinations = Set<String>()
            for rule in included {
                precondition(rule.matchDirection == .outbound && rule.matchLocalNetworkEndpoint == nil)
                if !trial {
                    precondition(rule.matchRemoteHostOrNetworkEndpoint == nil)
                    continue
                }
                guard case let .hostPort(host, port) = rule.matchRemoteHostOrNetworkEndpoint else { fatalError() }
                let remote = String(describing: host)
                precondition(Names.testHosts.contains(remote))
                let target = Destination(host: remote, port: port.rawValue)
                precondition(Destination(target.endpoint) == target)
                precondition(rule.matchRemotePrefix == (remote.contains(":") ? 128 : 32))
                precondition((rule.matchProtocol == .TCP && port.rawValue == 443) ||
                             (rule.matchProtocol == .UDP && port.rawValue == 53535))
                combinations.insert("\(remote):\(port.rawValue)")
            }
            precondition(!trial || combinations.count == 4)
            var bypass = Set<String>()
            for rule in excluded {
                guard case let .hostPort(host, port) = rule.matchRemoteHostOrNetworkEndpoint else { fatalError() }
                bypass.insert("\(host)/\(rule.matchRemotePrefix):\(port.rawValue)")
            }
            precondition(bypass == ["127.0.0.0/8:0", "::1/128:0", "169.254.0.0/16:0",
                                    "fe80::/10:0", "0.0.0.0/0:22", "::/0:22"])
        }
        print("Swift NetworkExtension rule objects checked in memory, no manager or provider started")
    }
}
