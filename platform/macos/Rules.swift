import Foundation
import Network
import NetworkExtension

enum NetworkRules {
    static func settings(trial: Bool) -> NETransparentProxyNetworkSettings {
        let settings = NETransparentProxyNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        func rule(_ address: String?, _ prefix: Int, _ port: UInt16,
                  _ transport: NENetworkRule.`Protocol`) -> NENetworkRule {
            let remote = address.map { Network.NWEndpoint.hostPort(host: .init($0), port: .init(rawValue: port)!) }
            return NENetworkRule(remoteNetworkEndpoint: remote, remotePrefix: prefix,
                                 localNetworkEndpoint: nil, localPrefix: 0, protocol: transport, direction: .outbound)
        }
        if trial {
            // macOS itself limits the trial before any code sees a flow.
            settings.includedNetworkRules = Names.testHosts.sorted().flatMap { ip -> [NENetworkRule] in
                let prefix = ip.contains(":") ? 128 : 32
                return [rule(ip, prefix, 443, .TCP), rule(ip, prefix, 53535, .UDP)]
            }
        } else {
            settings.includedNetworkRules = [rule(nil, 0, 0, .TCP), rule(nil, 0, 0, .UDP)]
        }
        settings.excludedNetworkRules = [
            rule("127.0.0.0", 8, 0, .any), rule("::1", 128, 0, .any),
            rule("169.254.0.0", 16, 0, .any), rule("fe80::", 10, 0, .any),
            rule("0.0.0.0", 0, 22, .TCP), rule("::", 0, 22, .TCP)
        ]
        return settings
    }
}

extension Destination {
    private static func address(_ bytes: Data, family: Int32) -> String {
        var text = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        let success = bytes.withUnsafeBytes { raw in
            inet_ntop(family, raw.baseAddress, &text, socklen_t(INET6_ADDRSTRLEN)) != nil
        }
        guard success else { return "" }
        return String(decoding: text.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }

    init?(_ endpoint: Network.NWEndpoint) {
        guard case let .hostPort(address, port) = endpoint else { return nil }
        let host: String
        switch address {
        case .ipv4(let ip): host = Self.address(ip.rawValue, family: AF_INET)
        case .ipv6(let ip): host = Self.address(ip.rawValue, family: AF_INET6)
        case .name(let name, _): host = name
        @unknown default: return nil
        }
        self.init(host: host, port: port.rawValue)
    }
    var endpoint: Network.NWEndpoint {
        .hostPort(host: .init(host), port: .init(rawValue: port)!)
    }
}
