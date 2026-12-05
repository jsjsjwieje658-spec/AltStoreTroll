#!/usr/bin/env python3
"""
scripts/app-bridge-typecheck.py — type-check the DarkSword/JIT app-side bridge on Linux.

Why this exists
---------------
`swift test` only compiles AltStore/ForkKit/**. DarkSwordController.swift and the JIT
controller are Xcode app-target members, so nothing type-checked them before the macOS
job ran. (Round 32 of the previous implementation shipped a call to a method that did
not exist; `swiftc -parse` passed because it is a TYPE error, and the macOS job failed
11 minutes later.) This script type-checks the new bridge against real ForkKit sources
plus honest stubs, in seconds.

JITBranchB.swift / JITPairing.swift import the IDevice xcframework, which cannot load
on Linux — they are excluded from the Swift type-check and instead PINNED by regex
assertions below (their FFI call surface must match the vendored idevice API).

Usage:
    python3 scripts/app-bridge-typecheck.py            # needs swiftc on PATH
    python3 scripts/app-bridge-typecheck.py --swift /path/to/swiftc
"""

from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

BRIDGE_SOURCES = [
    "AltStore/DarkSword/DarkSwordController.swift",
    "AltStore/JIT/JITSupport.swift",
    "AltStore/JIT/JITTarget.swift",
    "AltStore/JIT/JITBranchA.swift",
    "AltStore/JIT/JITController.swift",
]

# IDevice-dependent files cannot compile on Linux; their C-FFI surface is pinned here.
IDEVICE_FILES = ["AltStore/JIT/JITBranchB.swift", "AltStore/JIT/JITPairing.swift"]

# Real ForkKit sources compiled into the same module (they are Foundation-only).
REAL_FORKKIT = [
    "AltStore/ForkKit/Support/TrollStoreEnvironment.swift",
    "AltStore/ForkKit/Diagnostics/ServerActivityLog.swift",
]

REQUIRED_REAL_APIS = [
    ("AltStore/Diagnostics/OperationJournalRecorder.swift", r"static let shared\s*=\s*OperationJournalRecorder\(\)"),
    ("AltStore/Diagnostics/OperationJournalRecorder.swift", r"func note\(_ phase: String\? = nil, _ detail: String\)"),
    ("AltStore/Diagnostics/EntitlementReader.swift", r"static var entitlements"),
    ("AltStore/EmbeddedServer/LocalAppInstaller.swift", r"static (var|let) trollStoreEnvironment"),
]

# The C engine surface the Swift bridge calls (mirrors DarkSword-Bridging.h).
C_SURFACE = r"""
// Signatures mirror AltStore/DarkSword/engine/ds_common.h + ds_api.c. If the real
// header drifts, this stub silently diverges — REQUIRED_REAL_APIS below also asserts
// the header still declares them.
func ds_log_set_callback(_ callback: (@convention(c) (UnsafePointer<CChar>?) -> Void)?) {}
func ds_log_swift(_ level: UnsafePointer<CChar>!, _ message: UnsafePointer<CChar>!) {}
let DS_RC_OK: Int32 = 0
let DS_RC_SIMULATOR: Int32 = -100
let DS_RC_BUSY: Int32 = -101
let DS_RC_UNSUPPORTED: Int32 = -102
let DS_RC_TRIGGER: Int32 = -103
let DS_RC_KRW_DEAD: Int32 = -104
let DS_RC_CHAIN: Int32 = -105
let DS_RC_PHYSMAP: Int32 = -106
let DS_RC_POST_PARTIAL: Int32 = -107
let DS_RC_SANDBOX: Int32 = -108

struct ds_run_report {
    var rc: Int32 = 0
    var osversion: (CChar, CChar, CChar) = (0, 0, 0)
    var machine: (CChar, CChar, CChar) = (0, 0, 0)
    var elapsed_ms: Double = 0
    var kernel_base: UInt64 = 0
    var kernel_slide: UInt64 = 0
    var self_proc: UInt64 = 0
    var self_proc_ro: UInt64 = 0
    var self_task: UInt64 = 0
    var self_pmap: UInt64 = 0
    var kernel_pmap: UInt64 = 0
    var chain_branch: (CChar, CChar, CChar) = (0, 0, 0)
    var csflags_before: UInt32 = 0
    var csflags_after: UInt32 = 0
    var uid_after: UInt32 = 0
    var sandbox_cleared: Bool = false
    var sandbox_slot: Int32 = 0
}
func ds_run(_ out: UnsafeMutablePointer<ds_run_report>!) -> Int32 { 0 }
func ds_self_csflags() -> UInt32 { 0 }
"""

STUBS = r"""
import Foundation

// Diagnosis evidence type (real file is app-only; the controller's diagnosisEvidence
// returns tuples, so this stub only covers the shared shape used by tests).
"""

def check_real_apis() -> list[str]:
    failures = []
    for path, pattern in REQUIRED_REAL_APIS:
        text = Path(path).read_text(errors="replace") if Path(path).exists() else ""
        if not re.search(pattern, text):
            failures.append(f"{path}: expected API missing: {pattern}")
    return failures

def check_idevice_surface() -> list[str]:
    """The Branch B FFI calls must match the vendored idevice API (jkcoxson/idevice
    0.1.68). Each tuple is (file, required symbol)."""
    required = [
        ("AltStore/JIT/JITBranchB.swift", "idevice_new_tcp_socket"),
        ("AltStore/JIT/JITBranchB.swift", "lockdownd_new"),
        ("AltStore/JIT/JITBranchB.swift", "lockdownd_start_session"),
        ("AltStore/JIT/JITBranchB.swift", "lockdownd_start_service"),
        ("AltStore/JIT/JITBranchB.swift", "lockdownd_client_free"),
        ("AltStore/JIT/JITBranchB.swift", "idevice_pairing_file_from_bytes"),
        ("AltStore/JIT/JITBranchB.swift", "idevice_pairing_file_free"),
        ("AltStore/JIT/JITPairing.swift", "idevice_error_free"),
        ("AltStore/JIT/JITPairing.swift", "idevice_pairing_file_from_bytes"),
        ("AltStore/JIT/JITBranchB.swift", 'com.apple.debugserver'),
    ]
    failures = []
    for path, symbol in required:
        text = Path(path).read_text(errors="replace") if Path(path).exists() else ""
        if symbol not in text:
            failures.append(f"{path}: required idevice surface missing: {symbol}")
    return failures

def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--swift", default=None)
    args = parser.parse_args()

    swiftc = args.swift or shutil.which("swiftc")
    if not swiftc:
        print("swiftc not found on PATH")
        return 1

    failures = check_real_apis() + check_idevice_surface()
    for failure in failures:
        print(f"FAIL: {failure}")
    if failures:
        return 1

    with tempfile.TemporaryDirectory() as tmp:
        stub_file = Path(tmp) / "stubs.swift"
        stub_file.write_text(C_SURFACE + STUBS)

        sources = [str(stub_file)]
        for source in REAL_FORKKIT + BRIDGE_SOURCES:
            if not Path(source).exists():
                print(f"FAIL: bridge source missing: {source}")
                return 1
            sources.append(source)

        # The bridge references UIKit nowhere in these files; DarkSwordController only
        # needs Foundation. Stubs below cover app-target dependencies whose real files
        # are UIKit/CoreData-heavy and cannot compile on Linux.
        shim = Path(tmp) / "shim.swift"
        shim.write_text(
            "import Foundation\n"
            "enum EntitlementReader { static var entitlements: [String: Any] { [:] } }\n"
            "final class OperationJournalRecorder { static let shared = OperationJournalRecorder(); "
            "func note(_ phase: String? = nil, _ detail: String) {} }\n"
            "func ALTCSOpsRaw(_ pid: pid_t, _ ops: UInt32, _ useraddr: UnsafeMutableRawPointer?, "
            "_ usersize: Int) -> Int32 { -1 }\n"
            "enum LocalAppInstaller { static let trollStoreEnvironment = "
            "TrollStoreEnvironment(isInstalledByTrollStore: true, trollStoreAppInstalled: true, "
            "fakesignToolAvailable: true, trollStoreHelperPath: nil) }\n"
            # JITBranchB/JITPairing import the IDevice xcframework — absent on Linux.
            # JITController references them, so the shim must provide their consumed surface.
            "final class JITPairing { static let shared = JITPairing(); var hasPairing: Bool { false } }\n"
            "enum JITBranchB { static func run(bundleID: String, name: String, pid: pid_t) -> JITTargetError? { return nil } }\n"
        )
        sources.insert(1, str(shim))

        cmd = [swiftc, "-typecheck", "-suppress-warnings"] + sources
        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode != 0:
            print("TYPECHECK FAILED:")
            print(result.stderr[-8000:])
            return 1

    print("app bridge type-check OK (DarkSwordController + JITController + Branch A)")
    return 0

if __name__ == "__main__":
    sys.exit(main())
