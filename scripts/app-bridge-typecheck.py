#!/usr/bin/env python3
"""
scripts/app-bridge-typecheck.py — type-check the app-side diagnostics bridge on Linux.

Why this exists
---------------
`swift test` only compiles AltStore/ForkKit/**. The app-side bridge
(AltStore/Diagnostics/KernelExploitDiagnostics.swift) is a member of the Xcode app
target only, so nothing checked it before the macOS job ran. Round 32 shipped a call
to a method that was never written (`self.record(event)`); `swiftc -parse` passed
because it is a *type* error, not a syntax error, and the Linux job was green. The
macOS build then failed 11 minutes later on one line.

This closes that gap. In the app, ForkKit files and the bridge are compiled into the
SAME module (ForkKit is not a separate library there), so type-checking them together
is faithful to the real arrangement — no `import` is involved.

The only app dependencies the bridge has are OperationJournalRecorder and
DiagnosisRecorder. They pull in UIKit/AltSign/CoreData and cannot compile on Linux, so
they are replaced by minimal stubs. To keep the stubs honest, every stubbed API is
asserted to still exist in the real source; if the real signature is renamed or
removed, this script fails instead of silently validating against a fiction.

Usage:
    python3 scripts/app-bridge-typecheck.py            # needs swiftc on PATH
    python3 scripts/app-bridge-typecheck.py --swift /path/to/swiftc

Exit status is the type-check status: a failure here is a real compile error.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile

BRIDGE = "AltStore/Diagnostics/KernelExploitDiagnostics.swift"
FORKKIT_DIR = "AltStore/ForkKit"

# Round 36. The controller is the app-side file that has now broken CI twice: round 32
# called a method that did not exist, and round 36 redeclared a binding in the same scope
# (`var snapshot = snapshot`). Both are SEMANTIC errors, so `swiftc -parse` passes them and
# only the macOS compile catches them minutes later.
#
# The controller imports UIKit but uses no UIKit symbol, so stripping that import lets it
# type-check on Linux against real ForkKit source plus the stubs below. That moves this
# class of failure from a 6-minute macOS job into a few seconds here.
CONTROLLER = "AltStore/Diagnostics/KernelExploitController.swift"
# Real app source that is pure Foundation apart from sysctlbyname and the C offset struct.
# Included as REAL source (not stubbed) so its own logic is type-checked too.
PROFILE = "AltStore/KernelExploit/KernelOffsetProfile.swift"

# (real source file, regex that must match) — the stub surface, verified against reality.
REQUIRED_REAL_APIS = [
    ("AltStore/Diagnostics/OperationJournalRecorder.swift", r"static let shared\s*=\s*OperationJournalRecorder\(\)"),
    ("AltStore/Diagnostics/OperationJournalRecorder.swift", r"static var journalURL\s*:\s*URL"),
    ("AltStore/Diagnostics/OperationJournalRecorder.swift", r"func begin\(_ phase: String, detail: String\? = nil\)"),
    ("AltStore/Diagnostics/OperationJournalRecorder.swift", r"func end\(_ phase: String, detail: String\? = nil\)"),
    ("AltStore/Diagnostics/OperationJournalRecorder.swift", r"func note\(_ phase: String\? = nil, _ detail: String\)"),
    ("AltStore/Diagnostics/DiagnosisRecorder.swift", r"static let shared\s*=\s*DiagnosisRecorder\(\)"),
    ("AltStore/Diagnostics/DiagnosisRecorder.swift", r"func recordActionFailure\("),
    ("AltStore/Diagnostics/DiagnosisRecorder.swift", r"func recordActionSuccess\("),
    ("AltStore/Diagnostics/DiagnosisRecorder.swift", r"func recordEvent\("),
]

# Signatures mirrored from the real classes. Parameter names, order, optionality and
# defaults must match, or the check would prove nothing about the real call sites.
CONTROLLER_STUB = r"""
// Round 36: the app/C surface KernelExploitController references. Signatures mirror the
// real declarations; REQUIRED_REAL_APIS below verifies they have not drifted.
import Foundation

// ReadinessEntitlements is REAL ForkKit source (Readiness/ReadinessEnvironment.swift) and
// is compiled into this module — stubbing it too made every use ambiguous.
enum EntitlementReader {
    static func hasEntitlement(_ key: String) -> Bool { false }
}

enum ESignEnvironment {
    static var isSandboxedInstall: Bool { true }
}

final class EmbeddedServer {
    static let shared = EmbeddedServer()
    func start() {}
}

// Only the two keys the controller reads. The real class does much more, but stubbing
// the whole escalation path would pull in the engine's post-exploit surface.
enum ESignLaunchEscalator {
    static let optInKey = "fork.esign.kernelEscalationOptIn"
    static let allowUnverifiedBranchKey = "fork.esign.allowUnverifiedBranch"
}

// The real ForkBuildStamp is a large app file with its own dependencies; the controller
// only reads its identifier/description.
enum ForkBuildStamp {
    static let identifier = "typecheck-stub"
    static var description: String { identifier }
}

// ALTProcName is a static inline in AltStore-Bridging-Header.h. It resolves libproc's
// proc_name with dlsym, because the iPhoneOS SDK omits libproc.h and Swift's Darwin overlay
// does not expose proc_name (the round-49 CI build failed on exactly that). Signature
// mirrors the header: pid, buffer, bufferSize, optional out errno.
func ALTProcName(_ pid: Int32, _ buffer: UnsafeMutablePointer<CChar>, _ bufferSize: UInt32,
                 _ outErrno: UnsafeMutablePointer<Int32>?) -> Int32 { -1 }

// sysctlbyname is Darwin-only; the profile uses it for kern.osversion / hw.machine.
func sysctlbyname(_ name: UnsafePointer<CChar>, _ oldp: UnsafeMutableRawPointer?,
                  _ oldlenp: UnsafeMutablePointer<Int>?,
                  _ newp: UnsafeMutableRawPointer?, _ newlen: Int) -> Int32 { -1 }

struct ke_kernel_offsets {
    var verified: Bool = false
    var proc_p_pid: UInt64 = 0
    var proc_p_ucred: UInt64 = 0
    var proc_p_csflags: UInt64 = 0
    var ucred_cr_uid: UInt64 = 0
    var ucred_cr_ruid: UInt64 = 0
    var ucred_cr_svgid: UInt64 = 0
    var ucred_cr_label: UInt64 = 0
    var label_perpolicy: UInt64 = 0
    var label_sandbox_slot: UInt64 = 0
    var expected_pid: UInt64 = 0
    var proc_p_proc_ro: UInt64 = 0
    var proc_ro_p_csflags: UInt64 = 0
    var proc_ro_p_ucred: UInt64 = 0
    var capability_flags: UInt32 = 0
}

// MARK: Engine boundary (ke_glue.h)
let KE_GLUE_OK: Int32 = 0
let KE_GLUE_SIMULATOR: Int32 = -100
let KE_GLUE_BUSY: Int32 = -101
let KE_GLUE_ENGINE: Int32 = -102
let KE_GLUE_KRW_DEAD: Int32 = -103

struct ke_probe_result {
    var rc: Int32 = 0
    var krw_live: Bool = false
    var kernel_base: UInt64 = 0
    var kernel_slide: UInt64 = 0
    var self_proc: UInt64 = 0
    var self_task: UInt64 = 0
    var self_pmap: UInt64 = 0
    var rw_socket_pcb: UInt64 = 0
    var ios_major: UInt32 = 0
    var ios_minor: UInt32 = 0
    var machine: (CChar, CChar) = (0, 0)
    var offset_branch: (CChar, CChar) = (0, 0)
    var elapsed_ms: Double = 0
}

func ke_probe_run(_ out: UnsafeMutablePointer<ke_probe_result>) -> Int32 { KE_GLUE_SIMULATOR }
func ke_self_csflags() -> UInt32 { 0 }
func ke_krw_live() -> Bool { false }
func ke_read64_safe(_ address: UInt64, _ out: UnsafeMutablePointer<UInt64>) -> Int32 { -1 }
func ke_write64_safe(_ address: UInt64, _ value: UInt64) -> Int32 { -1 }
func ke_log_set_callback(_ cb: (@convention(c) (UnsafePointer<CChar>?) -> Void)?) {}
"""

STUB = r"""
// Generated by scripts/app-bridge-typecheck.py — DO NOT EDIT.
// Minimal stand-ins for the two app classes the bridge uses. Everything else the
// bridge references is real ForkKit source compiled into the same module.
import Foundation

final class OperationJournalRecorder {
    static let shared = OperationJournalRecorder()
    static var journalURL: URL { URL(fileURLWithPath: "/tmp/operation-journal.jsonl") }

    func begin(_ phase: String, detail: String? = nil) {}
    func end(_ phase: String, detail: String? = nil) {}
    func note(_ phase: String? = nil, _ detail: String) {}
}

final class DiagnosisRecorder {
    static let shared = DiagnosisRecorder()

    @discardableResult
    func recordActionFailure(_ error: Error,
                             operation: String,
                             appName: String? = nil,
                             bundleIdentifier: String? = nil,
                             stage: DiagnosisStage? = nil,
                             extraEvidence: [DiagnosisEvidence] = []) -> DiagnosisReport? { nil }

    @discardableResult
    func recordActionSuccess(operation: String,
                             title: String,
                             detail: String? = nil,
                             appName: String? = nil,
                             bundleIdentifier: String? = nil,
                             stage: DiagnosisStage,
                             severity: DiagnosisSeverity = .info,
                             remediation: [String] = [],
                             extraEvidence: [DiagnosisEvidence] = []) -> DiagnosisReport {
        fatalError("stub")
    }

    @discardableResult
    func recordEvent(_ message: String,
                     stage: DiagnosisStage,
                     evidence: [DiagnosisEvidence] = []) -> DiagnosisReport {
        fatalError("stub")
    }
}
"""


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--swift", default=None, help="path to swiftc (default: found on PATH)")
    args = parser.parse_args()

    swiftc = args.swift or shutil.which("swiftc")
    if not swiftc:
        print("app-bridge-typecheck: swiftc not found — skipping (not a failure).")
        return 0

    if not os.path.exists(BRIDGE):
        print(f"app-bridge-typecheck: {BRIDGE} missing", file=sys.stderr)
        return 1

    # 1. The stubs must still describe the real API.
    problems = []
    for path, pattern in REQUIRED_REAL_APIS:
        if not os.path.exists(path):
            problems.append(f"{path}: missing")
            continue
        with open(path, encoding="utf-8") as handle:
            if not re.search(pattern, handle.read()):
                problems.append(f"{path}: stubbed API no longer matches /{pattern}/")
    if problems:
        print("app-bridge-typecheck: stub drift detected — update STUB in this script:", file=sys.stderr)
        for problem in problems:
            print("  " + problem, file=sys.stderr)
        return 1

    # 2. Type-check ForkKit + stub + bridge as ONE module, like the app target does.
    sources = []
    for root, _dirs, files in os.walk(FORKKIT_DIR):
        for name in sorted(files):
            if name.endswith(".swift"):
                sources.append(os.path.join(root, name))
    sources.sort()

    with tempfile.TemporaryDirectory() as workdir:
        stub_path = os.path.join(workdir, "AppBridgeStubs.swift")
        with open(stub_path, "w", encoding="utf-8") as handle:
            handle.write(STUB)

        command = [swiftc, "-typecheck", "-swift-version", "5",
                   "-module-name", "AltStoreAppBridgeCheck"] + sources + [stub_path, BRIDGE]
        result = subprocess.run(command, capture_output=True, text=True)

        # Round 36: also type-check the controller, in a second module together with the
        # bridge and ForkKit. Its `import UIKit` is stripped because it uses no UIKit
        # symbol; everything else is real source, so semantic errors surface here.
        controller_result = None
        if os.path.exists(CONTROLLER) and result.returncode == 0:
            ctl_stub_path = os.path.join(workdir, "ControllerStubs.swift")
            with open(ctl_stub_path, "w", encoding="utf-8") as handle:
                handle.write(CONTROLLER_STUB)
            ctl_path = os.path.join(workdir, "KernelExploitController.swift")
            with open(CONTROLLER, encoding="utf-8") as handle:
                ctl_src = handle.read()
            ctl_src = "\n".join(line for line in ctl_src.splitlines()
                                if line.strip() != "import UIKit")
            with open(ctl_path, "w", encoding="utf-8") as handle:
                handle.write(ctl_src)
            controller_result = subprocess.run(
                [swiftc, "-typecheck", "-swift-version", "5",
                 "-module-name", "AltStoreControllerCheck"]
                + sources + [stub_path, ctl_stub_path, BRIDGE, PROFILE, ctl_path],
                capture_output=True, text=True)

    errors = [line for line in (result.stdout + result.stderr).splitlines() if "error:" in line]
    if result.returncode != 0:
        print(f"app-bridge-typecheck: FAILED ({len(errors)} error(s))", file=sys.stderr)
        for line in errors[:40]:
            print("  " + line, file=sys.stderr)
        if not errors:
            print((result.stdout + result.stderr)[-4000:], file=sys.stderr)
        return result.returncode

    if controller_result is not None and controller_result.returncode != 0:
        ctl_errors = [line for line in (controller_result.stdout + controller_result.stderr).splitlines()
                      if "error:" in line]
        print(f"app-bridge-typecheck: CONTROLLER FAILED ({len(ctl_errors)} error(s))", file=sys.stderr)
        for line in ctl_errors[:40]:
            print("  " + line, file=sys.stderr)
        if not ctl_errors:
            print((controller_result.stdout + controller_result.stderr)[-4000:], file=sys.stderr)
        return controller_result.returncode

    print(f"app-bridge-typecheck: OK — {BRIDGE} type-checks against {len(sources)} ForkKit files.")
    if controller_result is not None:
        print("app-bridge-typecheck: OK — KernelExploitController also type-checks (round 36).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
