import Darwin
import Foundation
import NetworkExtension
import Security
import SystemExtensions

private func note(_ text: String) {
    FileHandle.standardError.write(Data(("atomhop: " + text + "\n").utf8))
}

// Never modify a manager belonging to another provider or another instance.
private enum Managers {
    static func owner(_ manager: NETransparentProxyManager) -> String? {
        guard let proto = manager.protocolConfiguration as? NETunnelProviderProtocol else { return nil }
        return Session.owner(proto.providerConfiguration, provider: proto.providerBundleIdentifier,
                             label: manager.localizedDescription)
    }
    static func all() async throws -> [NETransparentProxyManager] {
        try await NETransparentProxyManager.loadAllFromPreferences()
    }
    static func empty() async throws {
        guard try await all().isEmpty else { throw CaptureError.conflict }
    }
    static func cleanup(_ uuid: String) async throws {
        let ours = try await all().filter { owner($0) == uuid }
        guard ours.count <= 1 else { throw CaptureError.conflict }
        guard let manager = ours.first else { return }
        try await manager.loadFromPreferences()
        guard owner(manager) == uuid else { throw CaptureError.conflict }
        if ![.disconnected, .invalid].contains(manager.connection.status) {
            manager.connection.stopVPNTunnel()
            for _ in 0..<30 {
                if [.disconnected, .invalid].contains(manager.connection.status) { break }
                try await Task.sleep(for: .milliseconds(100))
            }
        }
        guard owner(manager) == uuid else { throw CaptureError.conflict }
        try await manager.removeFromPreferences()
        guard try await !all().contains(where: { owner($0) == uuid }) else { throw CaptureError.unavailable }
    }
    static func recover() async throws {
        for manager in try await all() {
            guard let uuid = owner(manager), [.disconnected, .invalid].contains(manager.connection.status)
            else { throw CaptureError.conflict }
            try await cleanup(uuid)
        }
    }
}

private final class ExtensionRequest: NSObject, OSSystemExtensionRequestDelegate {
    private var waiter: CheckedContinuation<[OSSystemExtensionProperties], Error>?
    private var pending: OSSystemExtensionRequest?
    private func complete(_ result: Result<[OSSystemExtensionProperties], Error>) {
        guard let waiter else { return }
        self.waiter = nil
        pending = nil
        waiter.resume(with: result)
    }

    func submit(_ request: OSSystemExtensionRequest) async throws -> [OSSystemExtensionProperties] {
        defer { withExtendedLifetime(self) {} }
        return try await withCheckedThrowingContinuation { done in
            self.waiter = done
            self.pending = request
            request.delegate = self
            OSSystemExtensionManager.shared.submitRequest(request)
        }
    }
    func request(_ request: OSSystemExtensionRequest, actionForReplacingExtension existing: OSSystemExtensionProperties,
                 withExtension ext: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction {
        // Updating an already installed component requires a separate maintenance window.
        .cancel
    }
    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        note("Approve AtomHop Capture in System Settings to continue.")
    }
    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        if result == .completed { complete(.success([])) }
        else { note("macOS requires a restart before the extension change takes effect."); complete(.failure(CaptureError.unavailable)) }
    }
    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        complete(.failure(CaptureError.denied))
    }
    func request(_ request: OSSystemExtensionRequest, foundProperties properties: [OSSystemExtensionProperties]) {
        complete(.success(properties))
    }
    static func ready() async throws {
        let found = try await ExtensionRequest().submit(.propertiesRequest(forExtensionWithIdentifier: Names.provider, queue: .main))
        guard found.count == 1, let item = found.first,
              item.bundleIdentifier == Names.provider, item.bundleVersion == Names.build,
              item.isEnabled, !item.isAwaitingUserApproval, !item.isUninstalling else { throw CaptureError.invalid }
    }
}

private enum Safety {
    static func authorized() throws {
        guard geteuid() != 0, getuid() == geteuid(), getppid() > 1,
              Bundle.main.bundleURL.path == "/Applications/AtomHop Capture.app" else { throw CaptureError.denied }
        let team = try Identity.current(Names.host)
        let parent = try Identity.caller([kSecGuestAttributePid as String: getppid()],
                                         id: Names.host, developerID: true)
        guard team == parent else { throw CaptureError.denied }
    }

    static func exclusive() throws {
        guard let path = Bundle.main.executablePath else { throw CaptureError.invalid }
        // Held until process exit. This also serializes CLIs with different state directories.
        let descriptor = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard descriptor >= 0, flock(descriptor, LOCK_EX | LOCK_NB) == 0 else { throw CaptureError.conflict }
    }

    private static func read(_ path: String, _ args: [String]) throws -> String {
        let command = Process()
        command.executableURL = URL(fileURLWithPath: path)
        command.arguments = args
        command.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"]
        let out = Pipe()
        command.standardInput = FileHandle.nullDevice
        command.standardOutput = out
        command.standardError = FileHandle.nullDevice
        try command.run()
        let raw = out.fileHandleForReading.readDataToEndOfFile()
        command.waitUntilExit()
        guard command.terminationStatus == 0, let result = String(data: raw, encoding: .utf8),
              !result.isEmpty else { throw CaptureError.unavailable }
        return result.lowercased()
    }

    static func clear(includeExtensions: Bool) throws {
        let clients = try read("/bin/ps", ["-axo", "comm="])
        guard !Conflict.processes(clients) else { throw CaptureError.conflict }
        if includeExtensions {
            let items = try read("/usr/bin/systemextensionsctl", ["list"])
            guard !Conflict.extensions(items) else { throw CaptureError.conflict }
        }
    }
}

private final class Running {
    let watchdog = Watchdog()
    let session: Session
    let policy: Policy
    let raw: Data
    private var sequence: UInt64 = 0
    private var changed = false

    init() throws {
        raw = try PipeIO.line()
        policy = try Policy.decode(raw)
        guard policy.uid == geteuid() else { throw CaptureError.denied }
        session = Session(policy)
    }

    private func beat(_ connection: NETunnelProviderSession) async throws {
        guard now() < session.deadline, connection.status == .connected else { throw CaptureError.expired }
        sequence += 1
        let request = policy.heartbeat(sequence, reply: false)
        let receipt: Data? = try await withCheckedThrowingContinuation { done in
            do { try connection.sendProviderMessage(request) { data in done.resume(returning: data) } }
            catch { done.resume(throwing: error) }
        }
        guard let receipt, policy.check(receipt, reply: true) == sequence,
              now() < session.deadline else { throw CaptureError.badPeer }
        try watchdog.pulse()
    }

    func run() async throws {
        guard let executable = Bundle.main.executableURL else { throw CaptureError.invalid }
        try await watchdog.arm(session, executable: executable)
        try await ExtensionRequest.ready()
        try await Managers.empty()
        try Safety.clear(includeExtensions: true)
        guard PipeIO.startupAllowed(STDIN_FILENO) else { throw CaptureError.stopped }
        guard now() < min(session.deadline, session.start + 25) else { throw CaptureError.expired }

        let manager = NETransparentProxyManager()
        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = Names.provider
        proto.providerConfiguration = session.marker
        proto.serverAddress = "127.0.0.1"
        manager.protocolConfiguration = proto
        manager.localizedDescription = Names.profile
        manager.isOnDemandEnabled = false
        manager.isEnabled = true
        changed = true
        try await manager.saveToPreferences()
        try await manager.loadFromPreferences()
        guard Managers.owner(manager) == session.uuid, let connection = manager.connection as? NETunnelProviderSession
        else { throw CaptureError.invalid }
        try Safety.clear(includeExtensions: true)
        try watchdog.pulse()
        guard PipeIO.startupAllowed(STDIN_FILENO) else { throw CaptureError.stopped }
        guard now() < min(session.deadline, session.start + 25) else { throw CaptureError.expired }
        try connection.startTunnel(options: [Names.key: raw as NSData, "started": NSNumber(value: session.start)])
        for _ in 0..<45 {
            if connection.status == .connected { break }
            guard now() < session.deadline else { throw CaptureError.expired }
            try await Task.sleep(for: .milliseconds(100))
        }
        guard PipeIO.startupAllowed(STDIN_FILENO) else { throw CaptureError.stopped }
        try await beat(connection)
        try PipeIO.send(STDOUT_FILENO, 82)
        while now() < session.deadline {
            let input = try await PipeIO.wait(STDIN_FILENO, before: min(now() + 4, session.deadline))
            if input == 88 { return }
            guard input == 80 else { throw CaptureError.invalid }
            try Safety.clear(includeExtensions: sequence % 10 == 0)
            try await beat(connection)
            try PipeIO.send(STDOUT_FILENO, 80)
        }
    }

    func stop() async throws {
        if changed { try await Managers.cleanup(session.uuid) }
        // An expired monitor repeats the exact-UUID cleanup independently.
        do { try await watchdog.disarm() } catch { watchdog.trip() }
    }
}

@_cdecl("atomhop_capture_host")
public func enterCaptureHost() {
    Task {
        await Host.main()
        exit(0)
    }
    dispatchMain()
}

private enum Host {
    static func main() async {
        signal(SIGPIPE, SIG_IGN)
        guard CommandLine.arguments.count == 3, CommandLine.arguments[1] == "--capture-host" else { exit(2) }
        let operation = CommandLine.arguments[2]
        do {
            try Safety.authorized()
            if operation == "guard" {
                if getpgrp() != getpid() && setpgid(0, 0) != 0 { throw CaptureError.unavailable }
                try await Reaper.run(rollback: Managers.cleanup)
                exit(0)
            }
            try Safety.exclusive()
            switch operation {
            case "inspect":
                try Safety.clear(includeExtensions: true)
                try await ExtensionRequest.ready()
                try await Managers.empty()
                print("macos extension=ready manager=idle")
            case "install":
                try Safety.clear(includeExtensions: true)
                try await Managers.empty()
                _ = try await ExtensionRequest().submit(.activationRequest(forExtensionWithIdentifier: Names.provider, queue: .main))
                try await ExtensionRequest.ready()
                print("macos extension=installed capture=inactive")
            case "uninstall":
                try await Managers.empty()
                _ = try await ExtensionRequest().submit(.deactivationRequest(forExtensionWithIdentifier: Names.provider, queue: .main))
                print("macos extension=deactivated")
            case "recover":
                try await Managers.recover()
                print("macos manager=idle")
            case "serve":
                let running = try Running()
                do { try await running.run() }
                catch {
                    if now() >= running.session.deadline { try? PipeIO.send(STDOUT_FILENO, 84) }
                    else {
                        let code: UInt8
                        switch error {
                        case CaptureError.conflict: code = 66
                        case CaptureError.denied: code = 68
                        default: code = 69
                        }
                        try? PipeIO.send(STDOUT_FILENO, code)
                    }
                }
                DispatchQueue.global().asyncAfter(deadline: .now() + 11) { _exit(5) }
                try await running.stop()
                try? PipeIO.send(STDOUT_FILENO, 67)
            default: exit(2)
            }
        } catch CaptureError.conflict { exit(6) }
        catch CaptureError.denied { exit(4) }
        catch CaptureError.invalid { exit(3) }
        catch { exit(5) }
    }
}
