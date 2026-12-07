import Foundation

/// Served by the Tor extension, queried by the kill switch.
@objc protocol ProxyStatusService {
    func isRouting(reply: @escaping (Bool) -> Void)
}

enum ProxyStatus {
    static var machServiceName: String {
        Bundle.main.object(forInfoDictionaryKey: "ProxyMachServiceName") as? String ?? ""
    }
}

final class ProxyStatusListener: NSObject, NSXPCListenerDelegate, ProxyStatusService {
    private let listener: NSXPCListener
    private let status: () -> Bool

    init(listener: NSXPCListener, status: @escaping () -> Bool) {
        self.listener = listener
        self.status = status
        super.init()
        listener.delegate = self
        listener.resume()
    }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        connection.exportedInterface = NSXPCInterface(with: ProxyStatusService.self)
        connection.exportedObject = self
        connection.resume()
        return true
    }

    func isRouting(reply: @escaping (Bool) -> Void) { reply(status()) }
}

/// Anything but a timely yes counts as no.
final class ProxyStatusClient: @unchecked Sendable {
    private let makeConnection: () -> NSXPCConnection
    private let lock = NSLock()
    private var current: NSXPCConnection?

    init(makeConnection: @escaping () -> NSXPCConnection) { self.makeConnection = makeConnection }

    /// The timeout is shorter than the second after which TCP sends its first packet again.
    func isRouting(timeout: Duration = .milliseconds(800)) async -> Bool {
        let connection = connection()
        return await withCheckedContinuation { continuation in
            let once = Once(continuation)
            let proxy = connection.remoteObjectProxyWithErrorHandler { _ in once.resume(false) }
            guard let service = proxy as? ProxyStatusService else { return once.resume(false) }
            service.isRouting { once.resume($0) }
            Task {
                try? await Task.sleep(for: timeout)
                once.resume(false)
            }
        }
    }

    /// For callers that must answer at once.
    func waitForIsRouting(timeout: DispatchTimeInterval = .milliseconds(300)) -> Bool {
        let replied = DispatchSemaphore(value: 0)
        var routing = false
        let proxy = connection().remoteObjectProxyWithErrorHandler { _ in replied.signal() }
        guard let service = proxy as? ProxyStatusService else { return false }
        service.isRouting {
            routing = $0
            replied.signal()
        }
        return replied.wait(timeout: .now() + timeout) == .success && routing
    }

    private func connection() -> NSXPCConnection {
        lock.withLock {
            if let current { return current }
            let connection = makeConnection()
            connection.remoteObjectInterface = NSXPCInterface(with: ProxyStatusService.self)
            connection.invalidationHandler = { [weak self, weak connection] in
                guard let self else { return }
                lock.withLock { if self.current === connection { self.current = nil } }
            }
            connection.resume()
            current = connection
            return connection
        }
    }

    private final class Once: @unchecked Sendable {
        private let lock = NSLock()
        private var continuation: CheckedContinuation<Bool, Never>?
        init(_ continuation: CheckedContinuation<Bool, Never>) { self.continuation = continuation }

        func resume(_ value: Bool) {
            lock.withLock {
                defer { continuation = nil }
                return continuation
            }?.resume(returning: value)
        }
    }
}
