//
//  CorecryptoProbe.swift
//  AltStore (fork: embedded AltServer)
//
//  AltSign performs the GSA SRP exchange with Apple's private libcorecrypto
//  (`ccsrp_*`, `ccsha256_di`, `ccpbkdf2_hmac`, `cchmac*`, `ccaes_*`). The fork links
//  it through a generated stub (Dependencies/libcorecrypto-ios.tbd) and **weakly**,
//  so that a missing dylib cannot stop the app from launching — but then the import
//  is null and the SRP call would trap instead of reporting an error.
//
//  This probe turns that silent trap into a diagnosis: it asks dyld whether the
//  library and the SRP symbols really are there, and the recorder surfaces the answer
//  as evidence and, when absent, as an environment cause.
//

import Foundation

#if canImport(Darwin)
import Darwin
#endif

enum CorecryptoProbe {

    /// The dylib's install-name on iOS (dyld shared cache; re-exported by libSystem).
    /// Note: `/usr/lib/libcorecrypto.dylib` does not exist on iOS — only the
    /// `/usr/lib/system/` path does.
    static let path = "/usr/lib/system/libcorecrypto.dylib"

    /// Symbols AltSign cannot work without (the minimum SRP surface).
    static let requiredSymbols = ["ccsrp_client_start_authentication",
                                  "ccsrp_client_process_challenge",
                                  "ccsrp_client_verify_session",
                                  "ccsha256_di",
                                  "ccpbkdf2_hmac"]

    static var isAvailable: Bool {
        #if canImport(Darwin)
        guard let handle = dlopen(path, RTLD_LAZY) else { return false }
        dlclose(handle)
        return true
        #else
        return false
        #endif
    }

    /// Number of `requiredSymbols` that resolve at runtime (0…count).
    static var resolvedSymbolCount: Int {
        #if canImport(Darwin)
        guard let handle = dlopen(path, RTLD_LAZY) else { return 0 }
        defer { dlclose(handle) }
        return requiredSymbols.reduce(0) { $0 + (dlsym(handle, $1) != nil ? 1 : 0) }
        #else
        return 0
        #endif
    }

    static var missingSymbols: [String] {
        #if canImport(Darwin)
        guard let handle = dlopen(path, RTLD_LAZY) else { return requiredSymbols }
        defer { dlclose(handle) }
        return requiredSymbols.filter { dlsym(handle, $0) == nil }
        #else
        return requiredSymbols
        #endif
    }

    static var summary: String {
        let missing = missingSymbols
        return "\(requiredSymbols.count - missing.count)/\(requiredSymbols.count) srp symbols"
    }
}
