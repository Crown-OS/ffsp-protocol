// TCP transport for lanes, on Network.framework.
//
// Every FFSP lane is one TCP connection carrying frames back to back (8-byte header, body, tag).
// The phone always dials: the first lane to fileshare-linux's Wi-Fi listener (port 7423), and any
// further lane to the "host:port" endpoint a LaneInvite names. Each connection is pinned to one
// kind of interface so the scheduler really stripes over two physical links:
//
//   Medium.wifiInfra     -> requiredInterfaceType = .wifi
//   Medium.usbAccessory  -> requiredInterfaceType = .wiredEthernet (USB tethering, ipheth on Linux)
//
// iOS caveat (not verifiable without a device): with Personal Hotspot over USB the iPhone side of
// the link is a bridge interface, and NWPathMonitor may report it as .other instead of
// .wiredEthernet. `InterfacePicker` therefore falls back to an explicit NWInterface found by name
// ("bridge*", "en*" that is not Wi-Fi) or by holding an IPv4 address in 172.20.10.0/28.

#if canImport(Network)
import Foundation
import Network

public enum LaneRoute: Sendable, Equatable, CustomStringConvertible {
    case wifi
    case wired
    /// Let the system route (used by tests on the simulator / loopback).
    case any

    public var description: String {
        switch self {
        case .wifi: return "Wi-Fi"
        case .wired: return "USB"
        case .any: return "any interface"
        }
    }

    public init(medium: Medium) {
        switch medium {
        case .usbAccessory: self = .wired
        case .loopback: self = .any
        default: self = .wifi
        }
    }
}

/// Finds the interface for a route, including the USB-tether fallback described above.
public final class InterfacePicker: @unchecked Sendable {
    private let monitor = NWPathMonitor()
    private let queue = DispatchQueue(label: "ffsp.interfaces")
    private let lock = NSLock()
    private var interfaces: [NWInterface] = []

    public init() {
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            self.lock.lock(); self.interfaces = path.availableInterfaces; self.lock.unlock()
        }
        monitor.start(queue: queue)
    }

    deinit { monitor.cancel() }

    public var available: [NWInterface] { lock.lock(); defer { lock.unlock() }; return interfaces }

    /// Wired-looking interface for USB tethering: a real .wiredEthernet first, then a bridge.
    public func wiredInterface() -> NWInterface? {
        let all = available
        if let wired = all.first(where: { $0.type == .wiredEthernet }) { return wired }
        return all.first { $0.name.hasPrefix("bridge") || ($0.type == .other && $0.name.hasPrefix("en")) }
    }
}

public enum TransportError: Error, Sendable {
    case noInterface(LaneRoute)
    case failed(String)
    case closed
    case timedOut
}

/// One TCP connection, read as exact-length pieces and written in call order.
public final class FramedConnection: @unchecked Sendable {
    public let connection: NWConnection
    public let route: LaneRoute

    public init(host: String, port: UInt16, route: LaneRoute, picker: InterfacePicker? = nil) throws {
        let tcp = NWProtocolTCP.Options()
        tcp.noDelay = true
        tcp.enableKeepalive = true
        let params = NWParameters(tls: nil, tcp: tcp)
        params.prohibitedInterfaceTypes = [.cellular] // never let a lane fall back to mobile data
        switch route {
        case .wifi:
            params.requiredInterfaceType = .wifi
        case .wired:
            if let iface = picker?.wiredInterface(), iface.type != .wiredEthernet {
                params.requiredInterface = iface // hotspot bridge reported as .other
            } else {
                params.requiredInterfaceType = .wiredEthernet
            }
            params.prohibitedInterfaceTypes = [.cellular, .wifi]
        case .any:
            break
        }
        guard let nwPort = NWEndpoint.Port(rawValue: port) else { throw TransportError.failed("bad port \(port)") }
        connection = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: params)
        self.route = route
    }

    /// Parses "host:port" (IPv6 as "[addr]:port"), the LaneInvite endpoint format.
    public static func split(endpoint: String) -> (host: String, port: UInt16)? {
        guard let colon = endpoint.lastIndex(of: ":"), let port = UInt16(endpoint[endpoint.index(after: colon)...]) else { return nil }
        var host = String(endpoint[..<colon])
        if host.hasPrefix("[") && host.hasSuffix("]") { host = String(host.dropFirst().dropLast()) }
        return (host, port)
    }

    public func open(timeout: Duration = .seconds(10)) async throws {
        do { try await race(timeout) } catch { connection.cancel(); throw error }
    }

    private func race(_ timeout: Duration) async throws {
        try await withThrowingTaskGroup(of: Void.self) { group in
            group.addTask {
                try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
                    let once = OnceFlag()
                    self.connection.stateUpdateHandler = { state in
                        switch state {
                        case .ready: if once.claim() { cont.resume() }
                        case .failed(let e): if once.claim() { cont.resume(throwing: TransportError.failed("\(e)")) }
                        case .waiting(let e): if once.claim() { cont.resume(throwing: TransportError.failed("waiting: \(e)")) }
                        case .cancelled: if once.claim() { cont.resume(throwing: TransportError.closed) }
                        default: break
                        }
                    }
                    self.connection.start(queue: DispatchQueue(label: "ffsp.lane"))
                }
            }
            group.addTask {
                try await Task.sleep(for: timeout)
                self.connection.cancel() // resumes the waiting child so the group can finish
                throw TransportError.timedOut
            }
            defer { group.cancelAll() }
            try await group.next()
        }
    }

    /// Enqueues synchronously (so frames hit the socket in call order), then waits for the send.
    public func send(_ bytes: [UInt8]) async throws {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            connection.send(content: Data(bytes), completion: .contentProcessed { error in
                if let error { cont.resume(throwing: TransportError.failed("\(error)")) } else { cont.resume() }
            })
        }
    }

    public func receive(exactly n: Int) async throws -> [UInt8] {
        if n == 0 { return [] }
        var out: [UInt8] = []
        out.reserveCapacity(n)
        while out.count < n {
            let piece: [UInt8] = try await withCheckedThrowingContinuation { cont in
                connection.receive(minimumIncompleteLength: 1, maximumLength: n - out.count) { data, _, isComplete, error in
                    if let error { cont.resume(throwing: TransportError.failed("\(error)")) }
                    else if let data, !data.isEmpty { cont.resume(returning: [UInt8](data)) }
                    else if isComplete { cont.resume(throwing: TransportError.closed) }
                    else { cont.resume(returning: []) }
                }
            }
            out += piece
        }
        return out
    }

    /// Reads one frame: (header bytes, body+tag bytes).
    public func receiveFrame() async throws -> ([UInt8], [UInt8]) {
        let header = try await receive(exactly: FFSP.headerLength)
        let h = try FrameHeader(parsing: header)
        return (header, try await receive(exactly: h.trailingLength))
    }

    public func close() { connection.cancel() }
}

final class OnceFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var done = false
    func claim() -> Bool { lock.lock(); defer { lock.unlock() }; if done { return false }; done = true; return true }
}
#endif
