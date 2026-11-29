//
//  JITEndpointDiscovery.swift
//  AltStore
//
//  Discovers reachable on-device and local-VPN endpoints for lockdownd (port 62078)
//  and RemotePairing remoted (Bonjour `_remotepairing._tcp.` + port-scan fallback).
//
//  Crucial iOS <= 17.3 behavior verified on real iOS 16.7.16 hardware:
//    * `lockdownd` accepts a TCP handshake on `127.0.0.1:62078` and immediately tears
//      down the socket (`ECONNRESET` 54 / `EPIPE` 32) on the first plist message.
//    * A SYN-only connect probe therefore falsely marks `127.0.0.1` reachable and lets it
//      shadow `10.7.0.1` (LocalDevVPN/StosVPN) or `en0` (Wi-Fi).
//    * For `lockdownd`, we therefore order `manual -> vpnUtun (10.7.0.1) -> wifi -> loopback`
//      and verify each candidate with a real `LockdownProbeCodec` `QueryType` request/reply.
//

import Foundation
import Darwin

final class JITEndpointDiscovery {
    static let shared = JITEndpointDiscovery()

    enum LockdownProbeOutcome: Equatable {
        case answeredQueryType(String)
        case resetAfterAccept(String)
        case unreachable(String)
    }

    struct LockdownDiscoveryReport {
        var host: String?
        var attempts: [(host: String, source: JITEndpointCandidate.Source, outcome: LockdownProbeOutcome)]

        var diagnosticSummary: String {
            if let host {
                return "Lockdown QueryType answered at \(host):62078"
            }
            if self.attempts.isEmpty {
                return "No lockdown candidate hosts found."
            }
            return self.attempts.map { entry in
                let detail: String
                switch entry.outcome {
                case .answeredQueryType(let type):
                    detail = "ok (\(type))"
                case .resetAfterAccept(let reason):
                    detail = "rejected after accept (\(reason))"
                case .unreachable(let reason):
                    detail = "unreachable (\(reason))"
                }
                return "\(entry.host) [\(entry.source.label)]: \(detail)"
            }.joined(separator: "; ")
        }
    }

    private init() {}

    /// Enumerates candidate hosts in priority order:
    ///   * When `preferLoopback == false` (lockdownd & iOS 17.4+ VPN):
    ///     `manual` -> `vpnUtun` (`10.7.0.1` first) -> `wifi` (`en*`) -> `loopback` (last)
    ///   * When `preferLoopback == true`:
    ///     `manual` -> `loopback` -> `vpnUtun` -> `wifi`
    func candidateHosts(preferLoopback: Bool) -> [JITEndpointCandidate] {
        var raw: [JITEndpointCandidate] = []

        if let envHost = ProcessInfo.processInfo.environment[JITSupport.selfEndpointHostEnv],
           !envHost.isEmpty {
            let envPort = ProcessInfo.processInfo.environment[JITSupport.selfEndpointPortEnv].flatMap(UInt16.init)
            raw.append(JITEndpointCandidate(host: envHost, port: envPort, source: .manual))
        }

        if let manual = JITPairingStore.shared.manualHost {
            raw.append(JITEndpointCandidate(host: manual,
                                            port: JITPairingStore.shared.manualPort,
                                            source: .manual))
        }

        // Scan BSD interfaces for active utun / ipsec / en* addresses BEFORE adding fallback default VPN IP
        raw.append(contentsOf: self.scanInterfaceCandidates())

        // Standard LocalDevVPN / StosVPN reflection gateway
        raw.append(JITEndpointCandidate(host: EndpointDiscoveryPlanner.defaultLocalVPNHost,
                                        port: preferLoopback ? JITPairingStore.shared.lastConnectedPort : nil,
                                        source: .vpnUtun,
                                        interfaceName: "utun"))

        // Loopback (tested last for lockdownd because stock iOS lockdownd drops 127.0.0.1 after accept)
        raw.append(JITEndpointCandidate(host: EndpointDiscoveryPlanner.defaultLoopbackHost,
                                        port: preferLoopback ? JITPairingStore.shared.lastConnectedPort : nil,
                                        source: .loopback,
                                        interfaceName: "lo0"))

        return preferLoopback
            ? EndpointDiscoveryPlanner.orderCandidates(raw, preferLoopbackFirst: true)
            : EndpointDiscoveryPlanner.lockdownOrder(raw)
    }

    /// Probes for a reachable `lockdownd` TCP endpoint (port 62078) on iOS 14–17.3.x using a
    /// real `QueryType` plist handshake rather than SYN-only connect.
    func discoverLockdownEndpoint(timeout: TimeInterval = 0.6) -> String? {
        self.discoverLockdownEndpointReport(timeout: timeout).host
    }

    func discoverLockdownEndpointReport(timeout: TimeInterval = 0.6) -> LockdownDiscoveryReport {
        let candidates = self.candidateHosts(preferLoopback: false)
        var attempts: [(host: String, source: JITEndpointCandidate.Source, outcome: LockdownProbeOutcome)] = []

        for candidate in candidates {
            let port = EndpointDiscoveryPlanner.lockdownPort
            let outcome = Self.probeLockdownEndpoint(host: candidate.host, port: port, timeout: timeout)
            attempts.append((candidate.host, candidate.source, outcome))

            if case .answeredQueryType = outcome {
                JITPairingStore.shared.lastConnectedHost = candidate.host
                JITPairingStore.shared.lastConnectedPort = port
                return LockdownDiscoveryReport(host: candidate.host, attempts: attempts)
            }
        }

        return LockdownDiscoveryReport(host: nil, attempts: attempts)
    }

    /// Quick reachability check without throwing — used for UI status and `JITCapability`.
    func hasAnyReachableEndpoint(for strategy: JITTransportStrategy) -> Bool {
        switch strategy {
        case .lockdownTCP, .coreDeviceProxy:
            return self.discoverLockdownEndpoint(timeout: 0.35) != nil
        case .remotePairing:
            // If a VPN utun interface or manual host is up, RemotePairing is reachable (port resolved on demand).
            let ifaces = self.scanInterfaceCandidates()
            let hasVPN = ifaces.contains { $0.source == .vpnUtun }
            if hasVPN || JITPairingStore.shared.manualHost != nil {
                return true
            }
            return Self.canConnectTCP(host: EndpointDiscoveryPlanner.defaultLocalVPNHost,
                                      port: JITPairingStore.shared.lastConnectedPort ?? 49152,
                                      timeout: 0.15)
        }
    }

    /// Resolves `(host, port, sockaddrData)` for iOS 17.4+ RemotePairing (`remoted`) using:
    /// 1. Manual host + port override (if both set)
    /// 2. Cached `(lastConnectedHost, lastConnectedPort)` quick TCP check
    /// 3. Bonjour `_remotepairing._tcp.` discovery
    /// 4. Fast concurrent TCP port sweep across `49152...65535` (skipping `62078`) on active VPN/loopback hosts
    func resolveRemotePairingEndpoint(bonjourTimeout: TimeInterval = 2.0) -> (host: String, port: UInt16, addressData: Data)? {
        if let rawEnvHost = ProcessInfo.processInfo.environment[JITSupport.selfEndpointHostEnv],
           let envHost = EndpointDiscoveryPlanner.normalizeHost(rawEnvHost),
           let envPortStr = ProcessInfo.processInfo.environment[JITSupport.selfEndpointPortEnv],
           let envPort = UInt16(envPortStr),
           let data = Self.sockaddrData(host: envHost, port: envPort) {
            return (envHost, envPort, data)
        }

        if let manualHost = JITPairingStore.shared.manualHost,
           let manualPort = JITPairingStore.shared.manualPort,
           let data = Self.sockaddrData(host: manualHost, port: manualPort) {
            return (manualHost, manualPort, data)
        }

        if let rawLastHost = JITPairingStore.shared.lastConnectedHost,
           let lastHost = EndpointDiscoveryPlanner.normalizeHost(rawLastHost),
           let lastPort = JITPairingStore.shared.lastConnectedPort,
           lastPort != EndpointDiscoveryPlanner.lockdownPort,
           Self.canConnectTCP(host: lastHost, port: lastPort, timeout: 0.25),
           let data = Self.sockaddrData(host: lastHost, port: lastPort) {
            return (lastHost, lastPort, data)
        }

        let candidates = self.candidateHosts(preferLoopback: false)
        let allowedHosts = candidates.map(\.host)

        // Bonjour `_remotepairing._tcp.` discovery
        let bonjour = BonjourRemotePairingResolver(preferredHosts: allowedHosts)
        if let hit = bonjour.resolve(timeout: bonjourTimeout) {
            JITPairingStore.shared.lastConnectedHost = hit.host
            JITPairingStore.shared.lastConnectedPort = hit.port
            return hit
        }

        // Fallback: fast non-blocking TCP sweep across ephemeral ports 49152...65535
        let probeHosts = Array(allowedHosts.prefix(3))
        let preferredPort = JITPairingStore.shared.manualPort ?? JITPairingStore.shared.lastConnectedPort
        for host in probeHosts {
            if let port = Self.scanOpenRemotePairingPort(on: host, preferredPort: preferredPort),
               let data = Self.sockaddrData(host: host, port: port) {
                JITPairingStore.shared.lastConnectedHost = host
                JITPairingStore.shared.lastConnectedPort = port
                return (host, port, data)
            }
        }

        return nil
    }

    // MARK: - BSD interface enumeration

    private func scanInterfaceCandidates() -> [JITEndpointCandidate] {
        var ifaddrPtr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddrPtr) == 0, let firstAddr = ifaddrPtr else { return [] }
        defer { freeifaddrs(ifaddrPtr) }

        var results: [JITEndpointCandidate] = []
        var cursor: UnsafeMutablePointer<ifaddrs>? = firstAddr

        while let ifa = cursor {
            defer { cursor = ifa.pointee.ifa_next }

            let flags = Int32(ifa.pointee.ifa_flags)
            guard (flags & IFF_UP) != 0, (flags & IFF_RUNNING) != 0 else { continue }
            guard (flags & IFF_LOOPBACK) == 0 else { continue }
            guard let namePtr = ifa.pointee.ifa_name else { continue }
            let name = String(cString: namePtr)

            if name.hasPrefix("utun") || name.hasPrefix("ipsec") {
                let localAddr = Self.ipString(from: ifa.pointee.ifa_addr)
                if let dst = Self.ipString(from: ifa.pointee.ifa_dstaddr),
                   dst != "0.0.0.0",
                   dst != localAddr {
                    results.append(JITEndpointCandidate(host: dst, source: .vpnUtun, interfaceName: name))
                }
                if let localAddr, localAddr != "0.0.0.0", localAddr.hasPrefix("10.7.") {
                    // LocalDevVPN / StosVPN reflection pattern: local tunnel endpoint is 10.7.x.y,
                    // reflected lockdownd/remoted gateway is 10.7.0.1.
                    results.append(JITEndpointCandidate(host: EndpointDiscoveryPlanner.defaultLocalVPNHost,
                                                        source: .vpnUtun,
                                                        interfaceName: name))
                }
            } else if name.hasPrefix("en") {
                if let addr = Self.ipv4String(from: ifa.pointee.ifa_addr),
                   addr != "0.0.0.0",
                   !addr.hasPrefix("169.254.") {
                    results.append(JITEndpointCandidate(host: addr, source: .wifi, interfaceName: name))
                }
            }
        }

        return results
    }

    private static func ipv4String(from sockaddrPtr: UnsafeMutablePointer<sockaddr>?) -> String? {
        guard let sockaddrPtr, sockaddrPtr.pointee.sa_family == sa_family_t(AF_INET) else {
            return nil
        }
        return sockaddrPtr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { sin in
            var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            var addr = sin.pointee.sin_addr
            guard inet_ntop(AF_INET, &addr, &buf, socklen_t(buf.count)) != nil else {
                return nil
            }
            return String(cString: buf)
        }
    }

    private static func ipString(from sockaddrPtr: UnsafeMutablePointer<sockaddr>?) -> String? {
        guard let sockaddrPtr else { return nil }
        switch Int32(sockaddrPtr.pointee.sa_family) {
        case AF_INET:
            return self.ipv4String(from: sockaddrPtr)
        case AF_INET6:
            return sockaddrPtr.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { sin6 in
                var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                var addr = sin6.pointee.sin6_addr
                guard inet_ntop(AF_INET6, &addr, &buf, socklen_t(buf.count)) != nil else {
                    return nil
                }
                let text = String(cString: buf)
                return text.hasPrefix("fe80:") ? nil : text
            }
        default:
            return nil
        }
    }

    static func sockaddrData(host: String, port: UInt16) -> Data? {
        guard let cleanHost = EndpointDiscoveryPlanner.normalizeHost(host) else { return nil }

        var ipv4 = sockaddr_in()
        ipv4.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        ipv4.sin_family = sa_family_t(AF_INET)
        ipv4.sin_port = port.bigEndian
        if cleanHost.withCString({ inet_pton(AF_INET, $0, &ipv4.sin_addr) }) == 1 {
            return withUnsafeBytes(of: &ipv4) { Data($0) }
        }

        var ipv6 = sockaddr_in6()
        ipv6.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
        ipv6.sin6_family = sa_family_t(AF_INET6)
        ipv6.sin6_port = port.bigEndian
        if cleanHost.withCString({ inet_pton(AF_INET6, $0, &ipv6.sin6_addr) }) == 1 {
            return withUnsafeBytes(of: &ipv6) { Data($0) }
        }

        return nil
    }

    // MARK: - Lockdown QueryType Probe & TCP Reachability

    /// Connects to `(host, port)` and exchanges a `lockdownd` `QueryType` plist frame within `timeout`.
    /// Distinguishes an unresponsive peer (`.unreachable`), a peer that tears down `127.0.0.1` right
    /// after TCP accept (`.resetAfterAccept`), and an actual responding `lockdownd` (`.answeredQueryType`).
    static func probeLockdownEndpoint(host: String,
                                      port: UInt16 = EndpointDiscoveryPlanner.lockdownPort,
                                      timeout: TimeInterval = 0.6) -> LockdownProbeOutcome {
        guard let addressData = self.sockaddrData(host: host, port: port) else {
            return .unreachable("invalid address \(host)")
        }

        let family = addressData.withUnsafeBytes { raw -> Int32 in
            Int32(raw.assumingMemoryBound(to: sockaddr.self).baseAddress?.pointee.sa_family ?? sa_family_t(AF_INET))
        }

        let fd = Darwin.socket(family, SOCK_STREAM, 0)
        guard fd >= 0 else {
            return .unreachable(String(cString: strerror(errno)))
        }
        defer { Darwin.close(fd) }

        var noSigPipe: Int32 = 1
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

        let existingFlags = Darwin.fcntl(fd, F_GETFL, 0)
        _ = Darwin.fcntl(fd, F_SETFL, existingFlags | O_NONBLOCK)

        let deadline = Date().addingTimeInterval(max(0.15, timeout))
        func remainingMilliseconds() -> Int32 {
            let secs = deadline.timeIntervalSinceNow
            return max(0, Int32(secs * 1000))
        }

        let connectRc = addressData.withUnsafeBytes { raw -> Int32 in
            guard let sa = raw.baseAddress?.assumingMemoryBound(to: sockaddr.self) else {
                errno = EINVAL
                return -1
            }
            return Darwin.connect(fd, sa, socklen_t(addressData.count))
        }

        if connectRc != 0 {
            guard errno == EINPROGRESS else {
                return .unreachable(String(cString: strerror(errno)))
            }
            var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
            let waitMs = remainingMilliseconds()
            guard waitMs > 0, Darwin.poll(&pfd, 1, waitMs) > 0 else {
                return .unreachable("connect timeout")
            }
            var sockErr: Int32 = 0
            var errLen = socklen_t(MemoryLayout<Int32>.size)
            guard Darwin.getsockopt(fd, SOL_SOCKET, SO_ERROR, &sockErr, &errLen) == 0, sockErr == 0 else {
                return .unreachable(sockErr != 0 ? String(cString: strerror(sockErr)) : "socket error")
            }
        }

        // TCP handshake succeeded; send `QueryType` plist frame.
        let requestFrame = LockdownProbeCodec.queryTypeRequestPacket(label: "AltStore-Probe")
        guard !requestFrame.isEmpty else {
            return .unreachable("failed to encode QueryType frame")
        }

        var sent = 0
        while sent < requestFrame.count {
            let waitMs = remainingMilliseconds()
            guard waitMs > 0 else {
                return .resetAfterAccept("send timeout")
            }
            var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
            let prc = Darwin.poll(&pfd, 1, waitMs)
            if prc < 0 {
                if errno == EINTR { continue }
                return .resetAfterAccept(String(cString: strerror(errno)))
            }
            if prc == 0 {
                return .resetAfterAccept("send poll timeout")
            }

            let written = requestFrame.withUnsafeBytes { raw -> Int in
                guard let base = raw.baseAddress else { return -1 }
                return Darwin.send(fd, base.advanced(by: sent), requestFrame.count - sent, 0)
            }
            if written > 0 {
                sent += written
            } else if written < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
                continue
            } else {
                let errText = written == 0 ? "peer closed during send" : String(cString: strerror(errno))
                return .resetAfterAccept(errText)
            }
        }

        // Read `QueryType` plist reply frame.
        var rxBuffer = Data()
        var chunk = [UInt8](repeating: 0, count: 4096)

        while true {
            let waitMs = remainingMilliseconds()
            guard waitMs > 0 else {
                return .resetAfterAccept("QueryType reply timeout")
            }

            var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            let prc = Darwin.poll(&pfd, 1, waitMs)
            if prc < 0 {
                if errno == EINTR { continue }
                return .resetAfterAccept(String(cString: strerror(errno)))
            }
            if prc == 0 {
                return .resetAfterAccept("QueryType reply timeout")
            }

            let n = Darwin.recv(fd, &chunk, chunk.count, 0)
            if n > 0 {
                rxBuffer.append(chunk, count: n)
                switch LockdownProbeCodec.parseResponsePacket(rxBuffer) {
                case .incomplete:
                    continue
                case .validLockdown(let type):
                    return .answeredQueryType(type)
                case .unexpectedPayload(let detail):
                    return .resetAfterAccept(detail)
                }
            } else if n == 0 {
                return .resetAfterAccept("EOF (connection reset by peer)")
            } else if errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR {
                continue
            } else {
                return .resetAfterAccept(String(cString: strerror(errno)))
            }
        }
    }

    static func canConnectTCP(host: String, port: UInt16, timeout: TimeInterval) -> Bool {
        guard let addressData = self.sockaddrData(host: host, port: port) else {
            return false
        }

        let family = addressData.withUnsafeBytes { raw -> Int32 in
            Int32(raw.assumingMemoryBound(to: sockaddr.self).baseAddress?.pointee.sa_family ?? sa_family_t(AF_INET))
        }

        let fd = Darwin.socket(family, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { Darwin.close(fd) }

        var noSigPipe: Int32 = 1
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

        let existingFlags = Darwin.fcntl(fd, F_GETFL, 0)
        _ = Darwin.fcntl(fd, F_SETFL, existingFlags | O_NONBLOCK)

        let rc = addressData.withUnsafeBytes { raw -> Int32 in
            guard let sa = raw.baseAddress?.assumingMemoryBound(to: sockaddr.self) else {
                errno = EINVAL
                return -1
            }
            return Darwin.connect(fd, sa, socklen_t(addressData.count))
        }
        if rc == 0 { return true }
        guard errno == EINPROGRESS else { return false }

        var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
        let pollRc = Darwin.poll(&pfd, 1, Int32(max(10, timeout * 1000)))
        guard pollRc > 0 else { return false }

        var sockErr: Int32 = 0
        var errLen = socklen_t(MemoryLayout<Int32>.size)
        guard Darwin.getsockopt(fd, SOL_SOCKET, SO_ERROR, &sockErr, &errLen) == 0 else {
            return false
        }
        return sockErr == 0
    }

    private static func scanOpenRemotePairingPort(on host: String, preferredPort: UInt16?) -> UInt16? {
        guard let templateAddr = self.sockaddrData(host: host, port: 0),
              templateAddr.count == MemoryLayout<sockaddr_in>.size else {
            return nil
        }

        let allPorts = EndpointDiscoveryPlanner.remotePairingScanPorts(preferredPort: preferredPort)
        let batchSize = 128

        for batchStart in stride(from: 0, to: allPorts.count, by: batchSize) {
            let batch = Array(allPorts[batchStart..<min(batchStart + batchSize, allPorts.count)])
            var fds: [(fd: Int32, port: UInt16)] = []
            fds.reserveCapacity(batch.count)

            for port in batch {
                let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
                guard fd >= 0 else { continue }
                let flags = Darwin.fcntl(fd, F_GETFL, 0)
                _ = Darwin.fcntl(fd, F_SETFL, flags | O_NONBLOCK)

                var addr = sockaddr_in()
                withUnsafeMutableBytes(of: &addr) { _ = templateAddr.copyBytes(to: $0) }
                addr.sin_port = port.bigEndian

                let rc = withUnsafePointer(to: &addr) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { saPtr in
                        Darwin.connect(fd, saPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
                    }
                }
                if rc == 0 {
                    fds.forEach { Darwin.close($0.fd) }
                    Darwin.close(fd)
                    return port
                }
                if errno == EINPROGRESS {
                    fds.append((fd, port))
                } else {
                    Darwin.close(fd)
                }
            }

            guard !fds.isEmpty else { continue }

            var pollList = fds.map { pollfd(fd: $0.fd, events: Int16(POLLOUT), revents: 0) }
            let ready = pollList.withUnsafeMutableBufferPointer { buf in
                Darwin.poll(buf.baseAddress, nfds_t(buf.count), 25)
            }

            var foundPort: UInt16?
            if ready > 0 {
                for idx in 0..<pollList.count where (pollList[idx].revents & Int16(POLLOUT)) != 0 {
                    var sockErr: Int32 = 0
                    var errLen = socklen_t(MemoryLayout<Int32>.size)
                    if Darwin.getsockopt(fds[idx].fd, SOL_SOCKET, SO_ERROR, &sockErr, &errLen) == 0,
                       sockErr == 0 {
                        foundPort = fds[idx].port
                        break
                    }
                }
            }
            for item in fds { Darwin.close(item.fd) }
            if let foundPort {
                return foundPort
            }
        }

        return nil
    }
}

// MARK: - Bonjour `_remotepairing._tcp.` Resolver

private final class BonjourRemotePairingResolver: NSObject, NetServiceBrowserDelegate, NetServiceDelegate {
    private let preferredHosts: [String]
    private let lock = NSLock()
    private let doneSemaphore = DispatchSemaphore(value: 0)
    private var browser: NetServiceBrowser?
    private var services: [NetService] = []
    private var matched: (host: String, port: UInt16, addressData: Data)?

    init(preferredHosts: [String]) {
        self.preferredHosts = preferredHosts
        super.init()
    }

    func resolve(timeout: TimeInterval) -> (host: String, port: UInt16, addressData: Data)? {
        if Thread.isMainThread {
            let browser = NetServiceBrowser()
            browser.includesPeerToPeer = true
            browser.delegate = self
            browser.searchForServices(ofType: "_remotepairing._tcp.", inDomain: "local.")
            self.browser = browser

            let deadline = Date().addingTimeInterval(timeout)
            while self.currentMatch() == nil && Date() < deadline {
                RunLoop.current.run(mode: .default, before: min(deadline, Date().addingTimeInterval(0.05)))
            }
            self.teardownOnMain()
            return self.currentMatch()
        }

        DispatchQueue.main.async {
            let browser = NetServiceBrowser()
            browser.includesPeerToPeer = true
            browser.delegate = self
            browser.searchForServices(ofType: "_remotepairing._tcp.", inDomain: "local.")
            self.browser = browser
        }

        _ = self.doneSemaphore.wait(timeout: .now() + timeout)

        let cleanupDone = DispatchSemaphore(value: 0)
        DispatchQueue.main.async {
            self.teardownOnMain()
            cleanupDone.signal()
        }
        _ = cleanupDone.wait(timeout: .now() + .seconds(1))

        return self.currentMatch()
    }

    private func currentMatch() -> (host: String, port: UInt16, addressData: Data)? {
        self.lock.lock()
        defer { self.lock.unlock() }
        return self.matched
    }

    private func teardownOnMain() {
        self.browser?.stop()
        self.services.forEach { $0.stop() }
        self.services.removeAll()
        self.browser = nil
    }

    func netServiceBrowser(_ browser: NetServiceBrowser, didFind service: NetService, moreComing: Bool) {
        self.services.append(service)
        service.includesPeerToPeer = true
        service.delegate = self
        service.resolve(withTimeout: 1.5)
    }

    func netServiceDidResolveAddress(_ sender: NetService) {
        guard self.currentMatch() == nil, let addresses = sender.addresses else { return }

        // Prefer matching one of our active VPN/loopback hosts first, else first valid IPv4 address.
        var fallbackMatch: (host: String, port: UInt16, addressData: Data)?
        for data in addresses {
            guard let (ip, port) = Self.extractIPv4HostAndPort(from: data), port > 0 else { continue }
            if self.preferredHosts.contains(ip) {
                self.lock.lock()
                if self.matched == nil {
                    self.matched = (ip, port, data)
                }
                self.lock.unlock()
                self.doneSemaphore.signal()
                return
            }
            if fallbackMatch == nil {
                fallbackMatch = (ip, port, data)
            }
        }
        if let fallbackMatch {
            self.lock.lock()
            if self.matched == nil {
                self.matched = fallbackMatch
            }
            self.lock.unlock()
            self.doneSemaphore.signal()
        }
    }

    private static func extractIPv4HostAndPort(from addressData: Data) -> (String, UInt16)? {
        guard addressData.count >= MemoryLayout<sockaddr_in>.size else { return nil }
        return addressData.withUnsafeBytes { raw -> (String, UInt16)? in
            guard let sa = raw.baseAddress?.assumingMemoryBound(to: sockaddr.self),
                  sa.pointee.sa_family == sa_family_t(AF_INET) else {
                return nil
            }
            return raw.baseAddress!.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { sin in
                var addr = sin.pointee.sin_addr
                var hostBuf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                guard inet_ntop(AF_INET, &addr, &hostBuf, socklen_t(hostBuf.count)) != nil else {
                    return nil
                }
                let port = UInt16(bigEndian: sin.pointee.sin_port)
                return (String(cString: hostBuf), port)
            }
        }
    }
}
