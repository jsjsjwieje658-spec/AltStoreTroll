//
//  JITEndpointDiscovery.swift
//  AltStore
//
//  Discovers reachable on-device and local-VPN endpoints for lockdownd (port 62078)
//  and RemotePairing remoted (Bonjour `_remotepairing._tcp.` + port-scan fallback).
//

import Foundation
import Darwin

final class JITEndpointDiscovery {
    static let shared = JITEndpointDiscovery()

    private init() {}

    /// Enumerates candidate IPv4 hosts in priority order:
    /// 1. User manual host override (or helper env override)
    /// 2. Active `utun*` / `ipsec*` VPN tunnel peer & local addresses + `10.7.0.1`
    /// 3. `127.0.0.1` loopback (reachable when `no-sandbox` / TrollStore)
    /// 4. Active `en0` / Wi-Fi IPv4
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

        // Standard LocalDevVPN / StosVPN reflection gateway
        raw.append(JITEndpointCandidate(host: EndpointDiscoveryPlanner.defaultLocalVPNHost,
                                        port: JITPairingStore.shared.lastConnectedPort,
                                        source: .vpnUtun,
                                        interfaceName: "utun"))

        // Scan BSD interfaces for active utun / ipsec / en0 addresses
        raw.append(contentsOf: self.scanInterfaceCandidates())

        // Loopback (works directly under TrollStore `no-sandbox`)
        raw.append(JITEndpointCandidate(host: EndpointDiscoveryPlanner.defaultLoopbackHost,
                                        port: JITPairingStore.shared.lastConnectedPort,
                                        source: .loopback,
                                        interfaceName: "lo0"))

        return EndpointDiscoveryPlanner.orderCandidates(raw, preferLoopbackFirst: preferLoopback)
    }

    /// Probes for a reachable `lockdownd` TCP endpoint (port 62078) on iOS 14–17.3.x.
    func discoverLockdownEndpoint(timeout: TimeInterval = 0.35) -> String? {
        for candidate in self.candidateHosts(preferLoopback: true) {
            if Self.canConnectTCP(host: candidate.host,
                                  port: EndpointDiscoveryPlanner.lockdownPort,
                                  timeout: timeout) {
                JITPairingStore.shared.lastConnectedHost = candidate.host
                return candidate.host
            }
        }
        return nil
    }

    /// Quick reachability check without throwing — used for UI status and `JITCapability`.
    func hasAnyReachableEndpoint(for strategy: JITTransportStrategy) -> Bool {
        switch strategy {
        case .lockdownTCP, .coreDeviceProxy:
            return self.discoverLockdownEndpoint(timeout: 0.15) != nil
        case .remotePairing:
            // If a VPN utun interface or manual host is up, RemotePairing is reachable (port resolved on demand).
            let ifaces = self.scanInterfaceCandidates()
            let hasVPN = ifaces.contains { $0.source == .vpnUtun }
            if hasVPN || JITPairingStore.shared.manualHost != nil {
                return true
            }
            return Self.canConnectTCP(host: EndpointDiscoveryPlanner.defaultLocalVPNHost,
                                      port: JITPairingStore.shared.lastConnectedPort ?? 49152,
                                      timeout: 0.12)
        }
    }

    /// Resolves `(host, port, sockaddrData)` for iOS 17.4+ RemotePairing (`remoted`) using:
    /// 1. Manual host + port override (if both set)
    /// 2. Cached `(lastConnectedHost, lastConnectedPort)` quick TCP check
    /// 3. Bonjour `_remotepairing._tcp.` discovery
    /// 4. Fast concurrent TCP port sweep across `49152...65535` (skipping `62078`) on active VPN/loopback hosts
    func resolveRemotePairingEndpoint(bonjourTimeout: TimeInterval = 2.0) -> (host: String, port: UInt16, addressData: Data)? {
        if let envHost = ProcessInfo.processInfo.environment[JITSupport.selfEndpointHostEnv],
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

        if let lastHost = JITPairingStore.shared.lastConnectedHost,
           let lastPort = JITPairingStore.shared.lastConnectedPort,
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
            guard let namePtr = ifa.pointee.ifa_name else { continue }
            let name = String(cString: namePtr)

            if name.hasPrefix("utun") || name.hasPrefix("ipsec") {
                if let dst = Self.ipv4String(from: ifa.pointee.ifa_dstaddr), dst != "0.0.0.0" {
                    results.append(JITEndpointCandidate(host: dst, source: .vpnUtun, interfaceName: name))
                }
                if let addr = Self.ipv4String(from: ifa.pointee.ifa_addr), addr != "0.0.0.0" {
                    // LocalDevVPN / StosVPN reflection pattern: if local is 10.7.x.y, peer gateway is 10.7.0.1
                    if addr.hasPrefix("10.7.") {
                        results.append(JITEndpointCandidate(host: EndpointDiscoveryPlanner.defaultLocalVPNHost,
                                                            source: .vpnUtun,
                                                            interfaceName: name))
                    }
                    results.append(JITEndpointCandidate(host: addr, source: .vpnUtun, interfaceName: name))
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

    static func sockaddrData(host: String, port: UInt16) -> Data? {
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        guard host.withCString({ inet_pton(AF_INET, $0, &addr.sin_addr) }) == 1 else {
            return nil
        }
        return withUnsafeBytes(of: &addr) { Data($0) }
    }

    // MARK: - Non-blocking TCP probing

    static func canConnectTCP(host: String, port: UInt16, timeout: TimeInterval) -> Bool {
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        guard host.withCString({ inet_pton(AF_INET, $0, &addr.sin_addr) }) == 1 else {
            return false
        }

        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { Darwin.close(fd) }

        var nosigpipe: Int32 = 1
        Darwin.setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &nosigpipe, socklen_t(MemoryLayout<Int32>.size))

        let oldFlags = Darwin.fcntl(fd, F_GETFL, 0)
        _ = Darwin.fcntl(fd, F_SETFL, oldFlags | O_NONBLOCK)

        let res = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }

        if res == 0 {
            return true
        }
        guard errno == EINPROGRESS else {
            return false
        }

        var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
        let ms = max(10, Int32(timeout * 1000))
        let ready = Darwin.poll(&pfd, 1, ms)
        guard ready > 0, (pfd.revents & Int16(POLLOUT)) != 0 else {
            return false
        }

        var sockErr: Int32 = 0
        var errLen = socklen_t(MemoryLayout<Int32>.size)
        guard Darwin.getsockopt(fd, SOL_SOCKET, SO_ERROR, &sockErr, &errLen) == 0 else {
            return false
        }
        return sockErr == 0
    }

    /// Scans ephemeral RemotePairing ports using batches of non-blocking sockets with `poll()`,
    /// returning the first open TCP listener quickly without opening `16,000` FDs at once.
    private static func scanOpenRemotePairingPort(on host: String, preferredPort: UInt16?) -> UInt16? {
        var addrTemplate = sockaddr_in()
        addrTemplate.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addrTemplate.sin_family = sa_family_t(AF_INET)
        guard host.withCString({ inet_pton(AF_INET, $0, &addrTemplate.sin_addr) }) == 1 else {
            return nil
        }

        // Skip quick sweep if host itself is unreachable on an unrouted subnet
        let ports = EndpointDiscoveryPlanner.remotePairingScanPorts(preferredPort: preferredPort)
        let batchSize = 64

        for start in stride(from: 0, to: ports.count, by: batchSize) {
            let slice = Array(ports[start..<min(start + batchSize, ports.count)])
            var fds: [(fd: Int32, port: UInt16)] = []
            fds.reserveCapacity(slice.count)

            for port in slice {
                let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
                if fd < 0 { continue }
                var nosig: Int32 = 1
                Darwin.setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &nosig, socklen_t(MemoryLayout<Int32>.size))
                let flags = Darwin.fcntl(fd, F_GETFL, 0)
                _ = Darwin.fcntl(fd, F_SETFL, flags | O_NONBLOCK)

                var addr = addrTemplate
                addr.sin_port = port.bigEndian
                let r = withUnsafePointer(to: &addr) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                    }
                }
                if r == 0 {
                    Darwin.close(fd)
                    for other in fds { Darwin.close(other.fd) }
                    return port
                }
                if errno == EINPROGRESS {
                    fds.append((fd, port))
                } else {
                    // Instant EHOSTUNREACH / ENETUNREACH / EPERM: stop scanning this host immediately
                    let err = errno
                    Darwin.close(fd)
                    if err == EHOSTUNREACH || err == ENETUNREACH || err == EPERM || err == EACCES {
                        for other in fds { Darwin.close(other.fd) }
                        return nil
                    }
                }
            }

            guard !fds.isEmpty else { continue }
            var pollFDs = fds.map { pollfd(fd: $0.fd, events: Int16(POLLOUT), revents: 0) }
            let ready = Darwin.poll(&pollFDs, nfds_t(pollFDs.count), 45)
            var foundPort: UInt16?
            if ready > 0 {
                for idx in 0..<pollFDs.count where (pollFDs[idx].revents & Int16(POLLOUT)) != 0 {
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
