//
//  JITPairingStore.swift
//  AltStore
//
//  Stores Lockdown (.mobiledevicepairing) and RemotePairing (RPPairing) records for the
//  embedded AltServer JIT engine, validates imported pairing files via IDevice, and drives
//  on-device wireless/loopback pairing (_remotepairing-pairable-host._tcp + lockdownd TCP).
//

import Foundation
import Darwin
import UserNotifications
import IDevice

final class JITPairingStore {
    static let shared = JITPairingStore()

    static let didChangeNotification = Notification.Name("io.altstore.JITPairingStoreDidChange")

    private enum Keys {
        static let manualHost = "fork.jit.manualHost"
        static let manualPort = "fork.jit.manualPort"
        static let lastHost = "fork.jit.lastHost"
        static let lastPort = "fork.jit.lastPort"
        static let pairedDeviceName = "fork.jit.pairedDeviceName"
        static let pairedDeviceModel = "fork.jit.pairedDeviceModel"
        static let txmModeEnabled = "fork.jit.txmModeEnabled"
    }

    private let lock = NSLock()
    private let fileManager = FileManager.default

    private init() {}

    // MARK: - Storage paths

    var baseDirectoryURL: URL {
        if let overridePath = ProcessInfo.processInfo.environment[JITSupport.selfPairingDirEnv],
           !overridePath.isEmpty {
            return URL(fileURLWithPath: overridePath, isDirectory: true)
        }

        let appSupport = self.fileManager.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
        return appSupport
            .appendingPathComponent("JIT", isDirectory: true)
            .appendingPathComponent("Pairing", isDirectory: true)
    }

    var lockdownPairingURL: URL {
        self.baseDirectoryURL.appendingPathComponent("lockdown.mobiledevicepairing")
    }

    var rpPairingURL: URL {
        self.baseDirectoryURL.appendingPathComponent("rppairing.plist")
    }

    var hasLockdownPairing: Bool {
        self.fileManager.fileExists(atPath: self.lockdownPairingURL.path)
    }

    var hasRPPairing: Bool {
        self.fileManager.fileExists(atPath: self.rpPairingURL.path)
    }

    // MARK: - Endpoint & mode preferences

    var manualHost: String? {
        get {
            guard let raw = UserDefaults.standard.string(forKey: Keys.manualHost) else { return nil }
            return EndpointDiscoveryPlanner.normalizeHost(raw)
        }
        set {
            if let newValue, let normalized = EndpointDiscoveryPlanner.normalizeHost(newValue) {
                UserDefaults.standard.set(normalized, forKey: Keys.manualHost)
            } else {
                UserDefaults.standard.removeObject(forKey: Keys.manualHost)
            }
            NotificationCenter.default.post(name: Self.didChangeNotification, object: self)
        }
    }

    var manualPort: UInt16? {
        get {
            let val = UserDefaults.standard.integer(forKey: Keys.manualPort)
            return (1...65535).contains(val) ? UInt16(val) : nil
        }
        set {
            if let port = newValue, port > 0 {
                UserDefaults.standard.set(Int(port), forKey: Keys.manualPort)
            } else {
                UserDefaults.standard.removeObject(forKey: Keys.manualPort)
            }
            NotificationCenter.default.post(name: Self.didChangeNotification, object: self)
        }
    }

    var lastConnectedHost: String? {
        get { UserDefaults.standard.string(forKey: Keys.lastHost) }
        set { UserDefaults.standard.set(newValue, forKey: Keys.lastHost) }
    }

    var lastConnectedPort: UInt16? {
        get {
            let val = UserDefaults.standard.integer(forKey: Keys.lastPort)
            return (1...65535).contains(val) ? UInt16(val) : nil
        }
        set {
            if let port = newValue, port > 0 {
                UserDefaults.standard.set(Int(port), forKey: Keys.lastPort)
            } else {
                UserDefaults.standard.removeObject(forKey: Keys.lastPort)
            }
        }
    }

    var pairedDeviceName: String? {
        get { UserDefaults.standard.string(forKey: Keys.pairedDeviceName) }
        set { UserDefaults.standard.set(newValue, forKey: Keys.pairedDeviceName) }
    }

    var pairedDeviceModel: String? {
        get { UserDefaults.standard.string(forKey: Keys.pairedDeviceModel) }
        set { UserDefaults.standard.set(newValue, forKey: Keys.pairedDeviceModel) }
    }

    var txmModeEnabled: Bool {
        get { UserDefaults.standard.bool(forKey: Keys.txmModeEnabled) }
        set {
            UserDefaults.standard.set(newValue, forKey: Keys.txmModeEnabled)
            NotificationCenter.default.post(name: Self.didChangeNotification, object: self)
        }
    }

    // MARK: - Reading & Importing

    func lockdownPairingData() -> Data? {
        self.lock.lock()
        defer { self.lock.unlock() }
        return try? Data(contentsOf: self.lockdownPairingURL)
    }

    func rpPairingData() -> Data? {
        self.lock.lock()
        defer { self.lock.unlock() }
        return try? Data(contentsOf: self.rpPairingURL)
    }

    /// Reads an `RpPairingFileHandle` owned by the caller (free with `rp_pairing_file_free`).
    func copyRPPairingHandle() throws -> OpaquePointer {
        let url = self.rpPairingURL
        guard self.fileManager.fileExists(atPath: url.path) else {
            throw NSError(domain: "io.altstore.JIT", code: -17, userInfo: [
                NSLocalizedDescriptionKey: "RemotePairing file not found. Pair this device or import an RPPairing file first."
            ])
        }

        var handle: OpaquePointer?
        let err = url.path.withCString { pathPtr in
            rp_pairing_file_read(pathPtr, &handle)
        }
        if let err {
            let msg = Self.consumeFFIErrorMessage(err, fallback: "Failed to read RPPairing file")
            throw NSError(domain: "io.altstore.JIT", code: -17, userInfo: [NSLocalizedDescriptionKey: msg])
        }
        guard let handle else {
            throw NSError(domain: "io.altstore.JIT", code: -17, userInfo: [
                NSLocalizedDescriptionKey: "RPPairing reader returned nil."
            ])
        }
        return handle
    }

    /// Validates raw plist bytes using `IDevice` and saves them into the appropriate slot
    /// (`lockdown.mobiledevicepairing` or `rppairing.plist`).
    @discardableResult
    func importPairingData(_ data: Data) throws -> PairingFileInspection {
        var inspection = PairingFileClassifier.inspect(data: data)

        // Confirm & normalize through IDevice's actual parsers so corrupted/wrong files fail early.
        if inspection.kind == .rpPairing || Self.canParseAsRPPairing(data) {
            try Self.validateRPPairing(data)
            try self.saveRPPairingData(data, deviceName: inspection.deviceName, model: nil)
            inspection.kind = .rpPairing
            return inspection
        }

        if inspection.kind == .lockdown || Self.canParseAsLockdownPairing(data) {
            try Self.validateLockdownPairing(data)
            try self.saveLockdownPairingData(data)
            inspection.kind = .lockdown
            return inspection
        }

        throw NSError(domain: "io.altstore.JIT", code: -18, userInfo: [
            NSLocalizedDescriptionKey: "The selected file is neither a valid Lockdown (.mobiledevicepairing) record nor an RPPairing plist."
        ])
    }

    @discardableResult
    func importPairingFile(at url: URL) throws -> PairingFileInspection {
        let needsSecurityAccess = url.startAccessingSecurityScopedResource()
        defer {
            if needsSecurityAccess {
                url.stopAccessingSecurityScopedResource()
            }
        }
        let data = try Data(contentsOf: url)
        return try self.importPairingData(data)
    }

    func saveLockdownPairingData(_ data: Data) throws {
        self.lock.lock()
        defer { self.lock.unlock() }
        try self.fileManager.createDirectory(at: self.baseDirectoryURL, withIntermediateDirectories: true)
        try data.write(to: self.lockdownPairingURL, options: .atomic)
        NotificationCenter.default.post(name: Self.didChangeNotification, object: self)
    }

    func saveRPPairingData(_ data: Data, deviceName: String?, model: String?) throws {
        self.lock.lock()
        defer { self.lock.unlock() }
        try self.fileManager.createDirectory(at: self.baseDirectoryURL, withIntermediateDirectories: true)
        try data.write(to: self.rpPairingURL, options: .atomic)
        if let deviceName, !deviceName.isEmpty {
            self.pairedDeviceName = deviceName
        }
        if let model, !model.isEmpty {
            self.pairedDeviceModel = model
        }
        NotificationCenter.default.post(name: Self.didChangeNotification, object: self)
    }

    func clearPairingFiles() {
        self.lock.lock()
        try? self.fileManager.removeItem(at: self.lockdownPairingURL)
        try? self.fileManager.removeItem(at: self.rpPairingURL)
        self.lock.unlock()
        self.pairedDeviceName = nil
        self.pairedDeviceModel = nil
        NotificationCenter.default.post(name: Self.didChangeNotification, object: self)
    }

    // MARK: - Lockdown TCP pairing (iOS 14–17.3)

    /// Attempts to pair over TCP `lockdownd` (`62078`) on the given host (e.g. `127.0.0.1` or
    /// VPN/Wi-Fi IP) using `lockdownd_pair`. Shows the standard "Trust This Computer" prompt on device.
    func pairLockdownOverTCP(host: String = EndpointDiscoveryPlanner.defaultLoopbackHost) throws {
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = EndpointDiscoveryPlanner.lockdownPort.bigEndian
        guard host.withCString({ inet_pton(AF_INET, $0, &addr.sin_addr) }) == 1 else {
            throw NSError(domain: "io.altstore.JIT", code: -19, userInfo: [
                NSLocalizedDescriptionKey: "Invalid IPv4 address for Lockdown pairing: \(host)"
            ])
        }

        var socketHandle: OpaquePointer?
        let addrLen = idevice_socklen_t(MemoryLayout<sockaddr_in>.size)
        let sockErr = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: idevice_sockaddr.self, capacity: 1) { sa in
                "AltStore-Pair".withCString { label in
                    idevice_new_tcp_socket(sa, addrLen, label, &socketHandle)
                }
            }
        }
        if let sockErr {
            let msg = Self.consumeFFIErrorMessage(sockErr, fallback: "Failed to connect to lockdownd at \(host):62078")
            throw NSError(domain: "io.altstore.JIT", code: -20, userInfo: [NSLocalizedDescriptionKey: msg])
        }
        guard let socketHandle else {
            throw NSError(domain: "io.altstore.JIT", code: -20, userInfo: [
                NSLocalizedDescriptionKey: "Failed to create TCP socket to lockdownd."
            ])
        }

        var lockdownClient: OpaquePointer?
        let clientErr = lockdownd_new(socketHandle, &lockdownClient)
        if let clientErr {
            let msg = Self.consumeFFIErrorMessage(clientErr, fallback: "Failed to create lockdownd client")
            throw NSError(domain: "io.altstore.JIT", code: -20, userInfo: [NSLocalizedDescriptionKey: msg])
        }
        guard let lockdownClient else {
            throw NSError(domain: "io.altstore.JIT", code: -20, userInfo: [
                NSLocalizedDescriptionKey: "lockdownd client handle was nil."
            ])
        }
        defer { lockdownd_client_free(lockdownClient) }

        let hostID = UUID().uuidString.uppercased()
        let systemBUID = UUID().uuidString.uppercased()
        var pairingFile: OpaquePointer?
        let pairErr = hostID.withCString { hostPtr in
            systemBUID.withCString { buidPtr in
                "AltStore".withCString { namePtr in
                    lockdownd_pair(lockdownClient, hostPtr, buidPtr, namePtr, &pairingFile)
                }
            }
        }
        if let pairErr {
            let detail = Self.consumeFFIErrorMessage(pairErr, fallback: "Lockdown pairing failed")
            let hint: String
            if host == EndpointDiscoveryPlanner.defaultLoopbackHost
                || detail.localizedCaseInsensitiveContains("ConnectionReset")
                || detail.localizedCaseInsensitiveContains("BrokenPipe")
                || detail.localizedCaseInsensitiveContains("54")
                || detail.localizedCaseInsensitiveContains("32") {
                hint = " Stock iOS lockdownd blocks pairing over TCP/VPN/loopback. Generate a .mobiledevicepairing file once over USB (Mac/PC with Wi-Fi Sync enabled) and import it via Import Pairing File…."
            } else {
                hint = " (tap Trust on device if prompted)."
            }
            throw NSError(domain: "io.altstore.JIT", code: -21, userInfo: [NSLocalizedDescriptionKey: detail + hint])
        }
        guard let pairingFile else {
            throw NSError(domain: "io.altstore.JIT", code: -21, userInfo: [
                NSLocalizedDescriptionKey: "lockdownd_pair did not return a pairing record."
            ])
        }
        defer { idevice_pairing_file_free(pairingFile) }

        var rawPtr: UnsafeMutablePointer<UInt8>?
        var rawLen: UInt = 0
        let serErr = idevice_pairing_file_serialize(pairingFile, &rawPtr, &rawLen)
        if let serErr {
            let msg = Self.consumeFFIErrorMessage(serErr, fallback: "Failed to serialize Lockdown pairing record")
            throw NSError(domain: "io.altstore.JIT", code: -22, userInfo: [NSLocalizedDescriptionKey: msg])
        }
        guard let rawPtr, rawLen > 0 else {
            throw NSError(domain: "io.altstore.JIT", code: -22, userInfo: [
                NSLocalizedDescriptionKey: "Serialized Lockdown pairing record was empty."
            ])
        }
        let data = Data(bytes: rawPtr, count: Int(rawLen))
        idevice_data_free(rawPtr, rawLen)

        try self.saveLockdownPairingData(data)
        self.lastConnectedHost = host
    }

    // MARK: - Validation helpers

    private static func canParseAsRPPairing(_ data: Data) -> Bool {
        (try? self.validateRPPairing(data)) != nil
    }

    private static func validateRPPairing(_ data: Data) throws {
        var handle: OpaquePointer?
        let err = data.withUnsafeBytes { raw -> UnsafeMutablePointer<IdeviceFfiError>? in
            guard let ptr = raw.bindMemory(to: UInt8.self).baseAddress else { return nil }
            return rp_pairing_file_from_bytes(ptr, UInt(data.count), &handle)
        }
        if let err {
            let msg = Self.consumeFFIErrorMessage(err, fallback: "Invalid RPPairing data")
            throw NSError(domain: "io.altstore.JIT", code: -18, userInfo: [NSLocalizedDescriptionKey: msg])
        }
        guard let handle else {
            throw NSError(domain: "io.altstore.JIT", code: -18, userInfo: [NSLocalizedDescriptionKey: "Empty RPPairing file"])
        }
        rp_pairing_file_free(handle)
    }

    private static func canParseAsLockdownPairing(_ data: Data) -> Bool {
        (try? self.validateLockdownPairing(data)) != nil
    }

    private static func validateLockdownPairing(_ data: Data) throws {
        var handle: OpaquePointer?
        let err = data.withUnsafeBytes { raw -> UnsafeMutablePointer<IdeviceFfiError>? in
            guard let ptr = raw.bindMemory(to: UInt8.self).baseAddress else { return nil }
            return idevice_pairing_file_from_bytes(ptr, UInt(data.count), &handle)
        }
        if let err {
            let msg = Self.consumeFFIErrorMessage(err, fallback: "Invalid Lockdown pairing data")
            throw NSError(domain: "io.altstore.JIT", code: -18, userInfo: [NSLocalizedDescriptionKey: msg])
        }
        guard let handle else {
            throw NSError(domain: "io.altstore.JIT", code: -18, userInfo: [NSLocalizedDescriptionKey: "Empty Lockdown pairing file"])
        }
        idevice_pairing_file_free(handle)
    }

    static func consumeFFIErrorMessage(_ err: UnsafeMutablePointer<IdeviceFfiError>, fallback: String) -> String {
        let code = err.pointee.code
        let detail = err.pointee.message.flatMap { String(validatingUTF8: $0) }
        idevice_error_free(err)
        if let detail, !detail.isEmpty {
            return "\(fallback): \(detail) (code \(code))"
        }
        return "\(fallback) (code \(code))"
    }
}

// MARK: - On-Device RPPairing Host (_remotepairing-pairable-host._tcp)

/// Runs on-device RPPairing compatible with iOS 17.4–26+ (via LocalDevVPN / StosVPN / local network).
final class JITOnDevicePairingSession: NSObject {

    enum Phase: Equatable {
        case waitingForConnection
        case verifying
        case pin(String)
        case succeeded(name: String, model: String)
        case failed(String)
    }

    var onPhaseChanged: ((Phase) -> Void)?

    private let stateQueue = DispatchQueue(label: "io.altstore.jit.onDevicePairing")
    private var isCancelled = false
    private var netService: NetService?
    private var listenerFD: Int32 = -1
    private var activeConnectionFD: Int32 = -1
    private let hostname: String

    override init() {
        self.hostname = Self.makeHostname()
        super.init()
    }

    func start() {
        self.emit(.waitingForConnection)

        let rawSelf = Unmanaged.passRetained(self).toOpaque()
        let contextUInt = UInt(bitPattern: rawSelf)
        let hostname = self.hostname

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            defer {
                Unmanaged<JITOnDevicePairingSession>.fromOpaque(rawSelf).release()
            }
            guard let self else { return }

            let result = self.runPairing(contextUInt: contextUInt, hostname: hostname)
            DispatchQueue.main.async {
                self.stopAdvertising()
                self.closeFDs()
                switch result {
                case .success(let info):
                    self.emit(.succeeded(name: info.name, model: info.model))
                case .failure(let error):
                    if !self.checkCancelled() {
                        self.emit(.failed(error.localizedDescription))
                    }
                }
            }
        }
    }

    func cancel() {
        self.stateQueue.sync {
            self.isCancelled = true
        }
        DispatchQueue.main.async {
            self.stopAdvertising()
            self.closeFDs()
        }
    }

    private func checkCancelled() -> Bool {
        self.stateQueue.sync { self.isCancelled }
    }

    private func emit(_ phase: Phase) {
        DispatchQueue.main.async { [weak self] in
            self?.onPhaseChanged?(phase)
        }
    }

    fileprivate func presentPIN(_ pin: String) {
        guard !self.checkCancelled() else { return }
        self.emit(.pin(pin))

        let content = UNMutableNotificationContent()
        content.title = NSLocalizedString("AltStore Pairing Code", comment: "")
        content.body = String(format: NSLocalizedString("Enter pairing code %@ to finish pairing.", comment: ""), pin)
        content.sound = .default
        UNUserNotificationCenter.current().add(
            UNNotificationRequest(identifier: "altstore.jit.pairing.pin", content: content, trigger: nil)
        )
    }

    private func runPairing(contextUInt: UInt, hostname: String) -> Result<(name: String, model: String), Error> {
        var hostHandle: OpaquePointer?
        var serviceIDPtr: UnsafeMutablePointer<CChar>?
        var txtPtr: UnsafeMutablePointer<UInt8>?
        var txtLen: UInt = 0
        var hostAltIRK = [UInt8](repeating: 0, count: 16)

        let prepErr = hostAltIRK.withUnsafeMutableBufferPointer { irkBuf in
            hostname.withCString { namePtr in
                "Mac17,7".withCString { modelPtr in
                    pairable_host_prepare(
                        namePtr,
                        modelPtr,
                        false,
                        &hostHandle,
                        &serviceIDPtr,
                        &txtPtr,
                        &txtLen,
                        irkBuf.baseAddress
                    )
                }
            }
        }

        if let prepErr {
            let msg = JITPairingStore.consumeFFIErrorMessage(prepErr, fallback: "Failed to prepare pairing host")
            return .failure(NSError(domain: "io.altstore.JIT", code: -30, userInfo: [NSLocalizedDescriptionKey: msg]))
        }

        guard let hostHandle, let serviceIDPtr, let txtPtr else {
            pairable_host_free(hostHandle)
            idevice_string_free(serviceIDPtr)
            idevice_data_free(txtPtr, txtLen)
            return .failure(NSError(domain: "io.altstore.JIT", code: -30, userInfo: [
                NSLocalizedDescriptionKey: "Pairing host did not provide Bonjour advertisement details."
            ]))
        }

        defer {
            pairable_host_free(hostHandle)
            idevice_string_free(serviceIDPtr)
            idevice_data_free(txtPtr, txtLen)
        }

        let serviceID = String(cString: serviceIDPtr)
        let txtData = Data(bytes: txtPtr, count: Int(txtLen))
        let txtDict = Self.bonjourTXT(from: txtData) ?? [:]

        let listener: Int32
        do {
            listener = try Self.makeListenerSocket()
        } catch {
            return .failure(error)
        }

        let port = Self.listenerPort(listener)
        self.stateQueue.sync {
            self.listenerFD = listener
        }

        DispatchQueue.main.sync {
            guard !self.checkCancelled() else { return }
            let service = NetService(
                domain: "",
                type: "_remotepairing-pairable-host._tcp.",
                name: serviceID,
                port: Int32(port)
            )
            service.includesPeerToPeer = true
            service.setTXTRecord(NetService.data(fromTXTRecord: txtDict))
            service.publish()
            self.netService = service
        }

        let connFD = Darwin.accept(listener, nil, nil)
        guard connFD >= 0 else {
            let code = errno
            return .failure(NSError(domain: "io.altstore.JIT", code: Int(code), userInfo: [
                NSLocalizedDescriptionKey: self.checkCancelled() ? "Pairing cancelled." : "Failed to accept pairing connection (errno \(code))."
            ]))
        }

        self.stateQueue.sync {
            self.activeConnectionFD = connFD
        }

        self.emit(.verifying)

        var peerPtr: UnsafeMutablePointer<RpPairingPeerDeviceC>?
        var pairingHandle: OpaquePointer?
        let callbackCtx = UnsafeMutableRawPointer(bitPattern: contextUInt)

        let acceptErr = pairable_host_accept_fd(
            hostHandle,
            connFD,
            altStorePairingPINCallback,
            callbackCtx,
            &peerPtr,
            &pairingHandle
        )

        if let acceptErr {
            let msg = JITPairingStore.consumeFFIErrorMessage(acceptErr, fallback: "On-device pairing failed")
            rppairing_peer_device_free(peerPtr)
            return .failure(NSError(domain: "io.altstore.JIT", code: -31, userInfo: [NSLocalizedDescriptionKey: msg]))
        }

        guard let pairingHandle else {
            rppairing_peer_device_free(peerPtr)
            return .failure(NSError(domain: "io.altstore.JIT", code: -31, userInfo: [
                NSLocalizedDescriptionKey: "Pairing succeeded without returning an RPPairing file."
            ]))
        }
        defer {
            rp_pairing_file_free(pairingHandle)
            rppairing_peer_device_free(peerPtr)
        }

        // Write pairing file bytes to disk in JITPairingStore
        var outBytes: UnsafeMutablePointer<UInt8>?
        var outLen: UInt = 0
        let serErr = rp_pairing_file_to_bytes(pairingHandle, &outBytes, &outLen)
        if let serErr {
            let msg = JITPairingStore.consumeFFIErrorMessage(serErr, fallback: "Failed to serialize RPPairing file")
            return .failure(NSError(domain: "io.altstore.JIT", code: -32, userInfo: [NSLocalizedDescriptionKey: msg]))
        }
        guard let outBytes, outLen > 0 else {
            return .failure(NSError(domain: "io.altstore.JIT", code: -32, userInfo: [
                NSLocalizedDescriptionKey: "Serialized RPPairing file was empty."
            ]))
        }
        let pairingData = Data(bytes: outBytes, count: Int(outLen))
        idevice_data_free(outBytes, outLen)

        let deviceName = peerPtr?.pointee.name.map { String(cString: $0) } ?? "iPhone"
        let deviceModel = peerPtr?.pointee.model.map { String(cString: $0) } ?? "iOS"

        do {
            try JITPairingStore.shared.saveRPPairingData(pairingData, deviceName: deviceName, model: deviceModel)
        } catch {
            return .failure(error)
        }

        return .success((name: deviceName, model: deviceModel))
    }

    private func stopAdvertising() {
        self.netService?.stop()
        self.netService = nil
    }

    private func closeFDs() {
        self.stateQueue.sync {
            if self.activeConnectionFD >= 0 {
                Darwin.shutdown(self.activeConnectionFD, SHUT_RDWR)
                Darwin.close(self.activeConnectionFD)
                self.activeConnectionFD = -1
            }
            if self.listenerFD >= 0 {
                Darwin.shutdown(self.listenerFD, SHUT_RDWR)
                Darwin.close(self.listenerFD)
                self.listenerFD = -1
            }
        }
    }

    private static func makeListenerSocket() throws -> Int32 {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno), userInfo: [
                NSLocalizedDescriptionKey: "Could not create TCP pairing listener."
            ])
        }

        var yes: Int32 = 1
        Darwin.setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr = in_addr(s_addr: INADDR_ANY)

        let bindOK = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) == 0
            }
        }
        guard bindOK, Darwin.listen(fd, 1) == 0 else {
            let err = errno
            Darwin.close(fd)
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(err), userInfo: [
                NSLocalizedDescriptionKey: "Could not bind pairing listener (errno \(err))."
            ])
        }
        return fd
    }

    private static func listenerPort(_ fd: Int32) -> UInt16 {
        var addr = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        let ok = withUnsafeMutablePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.getsockname(fd, $0, &len) == 0
            }
        }
        return ok ? UInt16(bigEndian: addr.sin_port) : 0
    }

    private static func bonjourTXT(from data: Data) -> [String: Data]? {
        guard let plist = try? PropertyListSerialization.propertyList(from: data, format: nil),
              let dict = plist as? [String: Any] else {
            return nil
        }
        var out: [String: Data] = [:]
        for (k, v) in dict {
            if let s = v as? String {
                out[k] = Data(s.utf8)
            } else if let d = v as? Data {
                out[k] = d
            } else if let n = v as? NSNumber {
                out[k] = Data(n.stringValue.utf8)
            }
        }
        return out
    }

    private static func makeHostname() -> String {
        let chars = Array("abcdefghijklmnopqrstuvwxyz0123456789")
        let suffix = (0..<6).map { _ in chars[Int.random(in: 0..<chars.count)] }
        return "AltStore-\(String(suffix))"
    }
}

private func altStorePairingPINCallback(_ pinPtr: UnsafePointer<CChar>?, _ ctx: UnsafeMutableRawPointer?) {
    guard let pinPtr, let ctx else { return }
    let session = Unmanaged<JITOnDevicePairingSession>.fromOpaque(ctx).takeUnretainedValue()
    let pin = String(cString: pinPtr)
    session.presentPIN(pin)
}
