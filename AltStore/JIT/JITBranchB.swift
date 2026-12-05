//
//  JITBranchB.swift
//  AltStore (fork) — JIT rewrite, branch B: pairing file (the SideStore mechanism).
//
//  FLOW (SideStore/minimuxer's model, implemented with the fork's bundled idevice):
//    1. pairing record imported once (see JITPairing),
//    2. in-app lockdown session over loopback TCP 62078, authenticated WITH the
//       pairing record (idevice handles the lockdown protocol),
//    3. lockdownd StartService "com.apple.debugserver" → port + ssl flag,
//    4. attach the target with the GDB remote protocol: "$vAttach;<pid>" → the
//       debugserver ptrace-attaches (CS_DEBUGGED) → "$D" detach. Same end state as
//       branch A, obtained without ANY privileged context in our process.
//
//  SSL HONESTY NOTE: when lockdownd reports ssl=true for the service (modern iOS),
//  the stream needs TLS with the pairing's host identity. The bundled idevice
//  (0.1.68) exposes no TLS-service path (no adapter_new for plain sockets; the
//  adapter comes only from CoreDevice tunnels, iOS 17+). This implementation runs
//  the non-SSL path fully; for ssl=true it reports a precise failure instead of
//  pretending. The permanent fix is documented in docs/JIT_REWRITE.md (embed
//  minimuxer, or bump idevice to a version exposing the TLS adapter).
//

import Foundation
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif
import IDevice

enum JITBranchB {

    static func run(bundleID: String, name: String, pid: pid_t) -> JITTargetError? {
        guard let pairingData = JITPairing.shared.pairingData() else {
            return .pairingRequired
        }

        // 2. Lockdown session over loopback, authenticated with the pairing record.
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = in_port_t(62078).bigEndian
        address.sin_addr.s_addr = inet_addr("127.0.0.1")

        var socketHandle: OpaquePointer?
        let socketError = withUnsafePointer(to: &address) { pointer -> UnsafeMutablePointer<IdeviceFfiError>? in
            pointer.withMemoryRebound(to: idevice_sockaddr.self, capacity: 1) { sa in
                idevice_new_tcp_socket(sa, idevice_socklen_t(MemoryLayout<sockaddr_in>.size),
                                       "AltStore-JIT", &socketHandle)
            }
        }
        if let socketError {
            return .lockdown(JITFFI.message(socketError, fallback: "TCP connect"))
        }
        guard let socketHandle else {
            return .lockdown("TCP connect: no socket handle")
        }

        var client: OpaquePointer?
        if let clientError = lockdownd_new(socketHandle, &client) {
            return .lockdown(JITFFI.message(clientError, fallback: "lockdown client"))
        }
        guard let client else {
            return .lockdown("lockdown client handle nil")
        }
        defer { lockdownd_client_free(client) }

        // StartSession with the pairing record (TLS inside lockdown handled by idevice).
        var pairingFile: OpaquePointer?
        let parseError = pairingData.withUnsafeBytes { raw -> UnsafeMutablePointer<IdeviceFfiError>? in
            idevice_pairing_file_from_bytes(raw.baseAddress!.assumingMemoryBound(to: UInt8.self),
                                            UInt(raw.count), &pairingFile)
        }
        if let parseError {
            return .lockdown(JITFFI.message(parseError, fallback: "pairing parse"))
        }
        guard let pairingFile else {
            return .lockdown("pairing parse: no handle")
        }
        defer { idevice_pairing_file_free(pairingFile) }

        if let sessionError = lockdownd_start_session(client, pairingFile) {
            return .lockdown(JITFFI.message(sessionError, fallback: "start session (pairing record may be stale — re-export it)"))
        }

        // 3. StartService: com.apple.debugserver.
        var servicePort: UInt16 = 0
        var ssl = false
        if let serviceError = lockdownd_start_service(client, "com.apple.debugserver", &servicePort, &ssl) {
            return .lockdown(JITFFI.message(serviceError, fallback: "start debugserver"))
        }
        DS_LOG_SAFE("branchB: debugserver on port \(servicePort), ssl=\(ssl)")

        if ssl {
            return .lockdown("debugserver requires TLS; the bundled idevice 0.1.68 has no TLS-service path — see docs/JIT_REWRITE.md (this is a documented bring-up item, not a silent failure)")
        }

        // 4. Attach over the (non-SSL) RSP protocol.
        return attachViaRSP(port: servicePort, pid: pid, name: name)
    }

    // MARK: Minimal GDB RSP client (attach → detach)

    private enum RSPError: Error { case connect(Int32), send(Int32), recv(Int32), badFrame }

    private static func attachViaRSP(port: UInt16, pid: pid_t, name: String) -> JITTargetError? {
        do {
            let fd = try connectTCP(port: port)
            defer { close(fd) }

            // Frame helper: "$<data>#<2 checksum hex>", with '+' acks interleaved.
            func checksum(_ bytes: [UInt8]) -> String {
                let sum = bytes.reduce(0) { $0 &+ $1 }
                return String(format: "%02x", sum)
            }
            func sendPacket(_ data: String) throws {
                let payload = Array(data.utf8)
                let frame = "+$" + data + "#" + checksum(payload)
                let sent = frame.withCString { pointer -> Int in
                    send(fd, pointer, strlen(pointer), 0)
                }
                guard sent >= 0 else { throw RSPError.send(errno) }
                // Consume the '+' ack.
                var ack: UInt8 = 0
                var got = 0
                while got < 1 {
                    let n = recv(fd, &ack, 1, 0)
                    if n <= 0 { throw RSPError.recv(errno) }
                    if ack == UInt8(ascii: "+") { break }
                    got += n
                }
            }
            func readPacket() throws -> String {
                var data = ""
                var inBody = false
                var buffer: UInt8 = 0
                for _ in 0..<4096 {
                    let n = recv(fd, &buffer, 1, 0)
                    if n <= 0 { throw RSPError.recv(errno) }
                    if buffer == UInt8(ascii: "+") && !inBody { continue }
                    if buffer == UInt8(ascii: "$") { inBody = true; continue }
                    if buffer == UInt8(ascii: "#") {
                        _ = recv(fd, &buffer, 1, 0)   // checksum hi
                        _ = recv(fd, &buffer, 1, 0)   // checksum lo
                        _ = send(fd, "+", 1, 0)       // ack the packet
                        return data
                    }
                    if inBody { data.append(Character(UnicodeScalar(buffer))) }
                }
                throw RSPError.badFrame
            }

            // qSupported handshake (debugserver expects it before vAttach in practice).
            try? sendPacket("qSupported:multiprocess+")
            _ = try? readPacket()

            DS_LOG_SAFE("branchB: vAttach \(pid) (\(name))")
            try sendPacket(String(format: "vAttach;%x", pid))
            let attachReply = try readPacket()
            DS_LOG_SAFE("branchB: vAttach reply \(attachReply.prefix(48))")
            // A stop packet (T05/S05…) or OK means the debugserver attached. A plain
            // "E.." means the attach failed inside debugserver.
            if attachReply.hasPrefix("E") {
                return .debugserver("vAttach refused: \(attachReply)")
            }

            // Detach — the CS_DEBUGGED flag persists after the detach (the same
            // persistence branch A relies on; TrollStore proves it in jit.m).
            try sendPacket("D")
            _ = try? readPacket()

            guard JITSupport.targetIsDebugged(pid: pid) else {
                return .notDebuggedAfterAttach(rawFlags: JITSupport.csopsRaw(pid: pid))
            }
            DS_LOG_SAFE("branchB: target verified CS_DEBUGGED")
            return nil
        } catch RSPError.connect(let err) {
            return .debugserver("connect: errno \(err)")
        } catch RSPError.send(let err) {
            return .debugserver("send: errno \(err)")
        } catch RSPError.recv(let err) {
            return .debugserver("recv: errno \(err)")
        } catch {
            return .debugserver("malformed frame")
        }
    }

    private static func connectTCP(port: UInt16) throws -> Int32 {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { throw RSPError.connect(errno) }

        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = port.bigEndian
        address.sin_addr.s_addr = inet_addr("127.0.0.1")

        let rc = withUnsafePointer(to: &address) { pointer -> Int32 in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                connect(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard rc == 0 else {
            let err = errno
            close(fd)
            throw RSPError.connect(err)
        }
        return fd
    }
}
