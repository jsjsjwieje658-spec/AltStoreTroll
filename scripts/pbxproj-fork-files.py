#!/usr/bin/env python3
"""
scripts/pbxproj-fork-files.py — deterministic project.pbxproj patcher.

The Xcode project uses objectVersion 60 with classic (non-synchronised) groups, so
new source files must be added to:
  * PBXFileReference   (the file itself)
  * PBXBuildFile       (its membership in the Sources phase)
  * a PBXGroup         (so Xcode shows it in the navigator)
  * PBXSourcesBuildPhase of the AltStore target (so it is actually compiled)

Doing that by hand is how "written but never compiled" dead code happens, which is
exactly what we must avoid. This script is idempotent: running it twice changes
nothing, and `--verify` fails if any listed file is missing from the Sources phase.

Usage:
    python3 scripts/pbxproj-fork-files.py            # add/update
    python3 scripts/pbxproj-fork-files.py --verify   # check only (used by CI)
    python3 scripts/pbxproj-fork-files.py --remove <path> [--remove <path> ...]
"""

from __future__ import annotations

import argparse
import hashlib
import re
import sys

PROJECT = "AltStore.xcodeproj/project.pbxproj"
TARGET_NAME = "AltStore"

GROUP_NAME = "Fork Additions"

SOURCES = [
    "AltStore/main.swift",
    "AltStore/Components/AltContentUnavailableView.swift",
    "AltStore/EmbeddedServer/EmbeddedServer.swift",
    "AltStore/EmbeddedServer/EmbeddedServerCoordinator.swift",
    "AltStore/EmbeddedServer/OnDeviceJITAttacher.swift",
    "AltStore/EmbeddedServer/LoopbackConnection.swift",
    "AltStore/EmbeddedServer/EmbeddedServerRequestHandler.swift",
    "AltStore/EmbeddedServer/LocalAppInstaller.swift",
    "AltStore/EmbeddedServer/LocalFakesigner.swift",
    # Runs TrollStore's setuid helper (ldid + CoreTrust bypass + System registration), which
    # is the only signature installd accepts on a stock device.
    "AltStore/EmbeddedServer/TrollStoreHelperRunner.swift",
    # Reads an .ipa's ZIP central directory (no unzip) so the installer knows whether the
    # bundle carries embedded.mobileprovision before choosing a strategy.
    "AltStore/ForkKit/Support/IPAZipIndex.swift",
    # Round 21: reads the *target's* embedded entitlements, because AMFI's decision to skip
    # CS_DEBUGGED is made from the target's signature (get-task-allow / run-invalid-allow /
    # run-unsigned-code), not from ours.
    "AltStore/JIT/JITTargetAudit.swift",
    # The install ladder: TrollStore helper → Apple-signed bundle → in-process fakesign.
    "AltStore/ForkKit/Support/InstallStrategyPlan.swift",
    # C++ `try`/`catch` boundary around ldid's main (see LdidCallGuard.h).
    "AltStore/EmbeddedServer/LdidCallGuard.cpp",
    "AltStore/EmbeddedServer/LocalAnisetteProvider.swift",
    "AltStore/EmbeddedServer/AnisetteV3Client.swift",
    "AltStore/Diagnostics/DiagnosisRecorder.swift",
    "AltStore/Diagnostics/ForkBuildStamp.swift",
    # Round 22: mirrors Library/Diagnosis into Documents so a crash is readable from Files/Filza
    # even when Settings — the screen with the log viewer — is the screen that crashes.
    "AltStore/Diagnostics/ForkDiagnosticsExport.swift",
    "AltStore/Diagnostics/CorecryptoProbe.swift",
    "AltStore/Diagnostics/DeviceIdentity.swift",
    "AltStore/Diagnostics/EntitlementReader.swift",
    "AltStore/Diagnostics/OperationJournalRecorder.swift",
    "AltStore/Diagnostics/AppReadinessEnvironment.swift",
    "AltStore/Diagnostics/SelfTestRunner.swift",
    "AltStore/Diagnostics/DiagnosisLogViewController.swift",
    "AltStore/Diagnostics/DiagnosisReportViewController.swift",
    "AltStore/Diagnostics/EmbeddedServerStatusViewController.swift",
    "AltStore/Diagnostics/SettingsReadinessHeaderView.swift",
    "AltStore/ForkKit/Anisette/AnisetteSHA256.swift",
    "AltStore/ForkKit/Anisette/AnisetteV3Protocol.swift",
    "AltStore/ForkKit/Diagnostics/DiagnosisModels.swift",
    "AltStore/ForkKit/Diagnostics/DiagnosisRules.swift",
    "AltStore/ForkKit/Diagnostics/DiagnosisEngine.swift",
    "AltStore/ForkKit/Diagnostics/DiagnosisRedactor.swift",
    "AltStore/ForkKit/Diagnostics/DiagnosisLogStore.swift",
    "AltStore/ForkKit/Diagnostics/DiagnosisStageInference.swift",
    "AltStore/ForkKit/Diagnostics/OperationJournal.swift",
    "AltStore/ForkKit/Readiness/ReadinessModels.swift",
    "AltStore/ForkKit/Readiness/ReadinessEnvironment.swift",
    "AltStore/ForkKit/Readiness/ReadinessEngine.swift",
    "AltStore/ForkKit/Support/SelfInstallStager.swift",
    "AltStore/ForkKit/Support/AltStoreBundleIdentifier.swift",
    "AltStore/ForkKit/Support/AltSignAppleAPIErrorCodes.swift",
    "AltStore/ForkKit/Support/DeviceRegistration.swift",
    "AltStore/ForkKit/Support/DeviceUDID.swift",
    "AltStore/ForkKit/Support/FakesignPlan.swift",
    "AltStore/ForkKit/Support/LiveContainerInterop.swift",
    "AltStore/ForkKit/Support/MachOEntitlements.swift",
    "AltStore/ForkKit/Support/SigningAccountSnapshot.swift",
    "AltStore/ForkKit/Support/SigningContextReport.swift",
    "AltStore/ForkKit/Support/MainThread.swift",
    "AltStore/ForkKit/Support/TrollStoreEnvironment.swift",
    "AltStore/ForkKit/Support/TrollStoreHelperPlan.swift",
    # Round 31: platform-independent ClearSword per-version offset mirror + post-exploit
    # pure logic (csflags/word math/fail-closed validation). Safe in the default build;
    # the kernel exploit C + escalator stay opt-in (ALTSTORE_KERNEL_EXPLOIT).
    "AltStore/ForkKit/KernelExploit/ClearSwordVersionOffsets.swift",
    "AltStore/ForkKit/KernelExploit/KernelPostExploitLogic.swift",
    # Round 32: exploit diagnosis/logging. Pure logic in ForkKit so `swift test` on Linux
    # pins the safety properties (gate refusal != error, dangling kernel write == probable
    # panic, jetsam != panic, losing a race never blames offsets). No kernel code here.
    "AltStore/ForkKit/KernelExploit/KernelExploitTelemetry.swift",
    "AltStore/ForkKit/KernelExploit/ExploitFailure.swift",
    "AltStore/ForkKit/KernelExploit/ExploitRaceAnalyzer.swift",
    "AltStore/ForkKit/KernelExploit/ExploitCrashForensics.swift",
    "AltStore/ForkKit/KernelExploit/ExploitPreflight.swift",
    # App-side bridge: fsync'd journal FIRST, then the live buffer, then the persisted
    # report. Compiled unconditionally so a build that cannot start an escalation can
    # still explain a previous run.
    "AltStore/Diagnostics/KernelExploitDiagnostics.swift",
    # Round 33 (launch-crash fix): CKContainer must never be constructed without the
    # iCloud entitlements — it raises an ObjC exception Swift cannot catch, which aborted
    # the app inside iCloudAPI.shared's dispatch_once. Pure gate logic + ObjC @catch layer.
    "AltStore/ForkKit/Support/CloudKitAvailability.swift",
    "AltStore/Fediverse/ALTObjCExceptionGuard.m",
    "AltStore/Settings/SigningAccountViewController.swift",
    "AltStore/Settings/SigningCertificateExporter.swift",
    # Embedded AltServer debugserver JIT engine (IDevice):
    # `JITSupport` + `JITProtocolSupport` hold platform-independent decisions/RSP/DDI manifests;
    # `JITPairingStore`, `JITEndpointDiscovery`, `DeveloperDiskImageService`, `JITAppLauncher`,
    # `JITController`, `JITViewController` implement the real iOS 14–26+ debugserver JIT stack.
    "AltStore/ForkKit/JIT/JITSupport.swift",
    "AltStore/ForkKit/JIT/JITProtocolSupport.swift",
    "AltStore/ForkKit/JIT/JITVerification.swift",
    # Round 15: reads notBefore/notAfter out of a DER certificate (AltSign has no expiry, and
    # SecCertificateCopyValues is not visible to Swift on iOS).
    "AltStore/ForkKit/Support/X509Validity.swift",
    "AltStore/JIT/JITRuntimeProbe.c",
    "AltStore/JIT/TrollStoreJIT.swift",
    "AltStore/JIT/JITPairingStore.swift",
    "AltStore/JIT/JITEndpointDiscovery.swift",
    "AltStore/JIT/DeveloperDiskImageService.swift",
    "AltStore/JIT/JITAppLauncher.swift",
    "AltStore/JIT/JITController.swift",
    "AltStore/JIT/JITViewController.swift",
    # Round 30: keeps JIT attached to the app's LIVE pid across relaunches (CS_DEBUGGED is
    # per-process). Self-heals the common "return to AltStore" flow; verify-live on the real pid.
    "AltStore/JIT/JITLiveSession.swift",
    # Round 15, tasks 4 + 5: Shortcuts inventory (LaunchServices) and single-app refresh.
    "AltStore/Intents/DeviceApps.swift",
    "AltStore/Intents/DeviceAwareViewAppIntentHandler.swift",
    "AltStore/Intents/App Intents/RefreshAppIntent.swift",
    "AltStore/ForkKit/Transport/LoopbackChannel.swift",
    # Round 20: Settings → Server Alt. The ring buffer of what the embedded server did (ForkKit so
    # the tests cover it) and the console screen that renders it.
    "AltStore/ForkKit/Diagnostics/ServerActivityLog.swift",
    "AltStore/Diagnostics/AltServerConsoleViewController.swift",
    # Round 34: the kernel escalation is finally COMPILED. Until now these three files
    # were behind #if ALTSTORE_KERNEL_EXPLOIT *and* absent from this list, so no shipped
    # IPA contained the exploit at all — the exported diagnosis had zero escalation lines.
    "AltStore/KernelExploit/ESignEnvironment.swift",
    "AltStore/KernelExploit/ESignLaunchEscalator.swift",
    "AltStore/KernelExploit/KernelOffsetProfile.swift",
    # Derives post-exploit offsets from the live kernel, accepting only a UNIQUE match
    # against a value the process already knows (pid / csops cs_flags / uid).
    "AltStore/ForkKit/KernelExploit/KernelOffsetDiscovery.swift",
    # Round 36: automatic offset discovery for every line ClearSword supports. Priors are
    # hypotheses with provenance; the resolver verifies them against pid/cs_flags/uid and
    # searches a bounded neighbourhood only when verification fails; the store persists a
    # verified chain per (build, machine) so one device can teach the next.
    "AltStore/ForkKit/KernelExploit/KernelOffsetPriors.swift",
    "AltStore/ForkKit/KernelExploit/KernelChainResolver.swift",
    "AltStore/ForkKit/KernelExploit/KernelApertureProbe.swift",
    # Round 46: consumes a PROVEN aperture alias and writes credentials through it. Without
    # this entry the file would exist but never be compiled into the app — the exact
    # "written but never compiled" failure this script exists to prevent.
    "AltStore/ForkKit/KernelExploit/KernelPhysicalWritePath.swift",
    # Round 47b: read-only survey that names the Sandbox MAC slot from evidence.
    "AltStore/ForkKit/KernelExploit/KernelMacLabelSurvey.swift",
    "AltStore/ForkKit/KernelExploit/KernelProcRoIdentity.swift",
    "AltStore/ForkKit/KernelExploit/KernelOffsetProfileStore.swift",
    # Round 35: where the credential fields actually live (proc_ro, read-only zone) and
    # whether a plain kernel write can reach them. Prevents the write that would panic.
    "AltStore/ForkKit/KernelExploit/KernelCredentialLayout.swift",
    # Round 35: the launch decision + the persisted circuit breaker that keeps auto-run
    # from becoming a launch/panic/reboot loop.
    "AltStore/ForkKit/KernelExploit/KernelExploitAutoRun.swift",
    # The screen the user asked for: verdict, gates, parameters, patch plan, engine log.
    "AltStore/Diagnostics/KernelExploitController.swift",
    "AltStore/Diagnostics/KernelExploitViewController.swift",
    # Engine boundary: log capture, a kernel read that returns an error instead of the
    # vendored `while(1);`, and the staged probe. Compiled on every platform (stubs on sim).
    "AltStore/KernelExploit/ke_glue.c",
    # Post-exploitation + the vendored ClearSword engine (CVE-2025-43520).
    # These are excluded from simulator builds; see SIMULATOR_EXCLUDED_SOURCES.
    "AltStore/KernelExploit/post_exploit.c",
    "AltStore/KernelExploit/ClearSword/poc.c",
    "AltStore/KernelExploit/ClearSword/krw.c",
    "AltStore/KernelExploit/ClearSword/kmem.c",
    "AltStore/KernelExploit/ClearSword/phys_oob.c",
    "AltStore/KernelExploit/ClearSword/socket.c",
    "AltStore/KernelExploit/ClearSword/surface.c",
    "AltStore/KernelExploit/ClearSword/free_thread.c",
    "AltStore/KernelExploit/ClearSword/utils.c",
]

# Round 34. The exploit engine is device-only. It is excluded from the simulator build
# rather than guarded with #if inside every file, and ke_glue.c supplies refusing stubs
# for the three symbols Swift references (clearsword_run, ke_krw_is_live, ke_post_exploit)
# so the whole Swift layer still compiles and links for the simulator CI job.
SIMULATOR_EXCLUDED_SOURCES = [
    "post_exploit.c",
    "poc.c",
    "krw.c",
    "kmem.c",
    "phys_oob.c",
    "socket.c",
    "surface.c",
    "free_thread.c",
    "utils.c",
]

# ClearSword creates IOSurface objects (surface.c), so the framework must be linked on
# device. It exists in the simulator SDK too, and linking it there is harmless.
IOSURFACE_LINK = ["-framework", "IOSurface"]


# Targets that legitimately require a newer OS than the app itself: they are
# MarketplaceKit-based (iOS 17.4+ only) and are not used by the sideload paths.
TARGET_MINIMUM_OVERRIDES = {
    "AltMarketplace": "17.4",
}


def ensure_target_minimums(content: str) -> str:
    """Set per-target IPHONEOS_DEPLOYMENT_TARGET overrides (idempotent)."""
    for target, version in TARGET_MINIMUM_OVERRIDES.items():
        match = re.search(
            r"/\* " + re.escape(target) + r" \*/ = \{\n\t\t\tisa = PBXNativeTarget;.*?"
            r"buildConfigurationList = ([A-F0-9]{24})",
            content,
            flags=re.DOTALL,
        )
        if not match:
            continue

        config_list = match.group(1)
        list_block = re.search(
            config_list + r" /\* Build configuration list for PBXNativeTarget \"" + re.escape(target) +
            r"\" \*/ = \{.*?buildConfigurations = \((.*?)\);",
            content,
            flags=re.DOTALL,
        )
        if not list_block:
            continue

        for config_id in re.findall(r"([A-F0-9]{24})", list_block.group(1)):
            config = re.search(
                config_id + r" /\* (?:Debug|Release) \*/ = \{\n\t\t\tisa = XCBuildConfiguration;\n\t\t\tbuildSettings = \{",
                content,
            )
            if not config:
                continue
            body_start = config.end()
            body_end = content.index("\n\t\t\t};", body_start)
            body = content[body_start:body_end]
            if "IPHONEOS_DEPLOYMENT_TARGET" in body:
                continue
            content = (content[:body_start] + "\n\t\t\t\tIPHONEOS_DEPLOYMENT_TARGET = " + version + ";"
                       + content[body_start:])
    return content


def ensure_no_marketplace_condition(content: str) -> str:
    """The fork ships as a TrollStore/Classic build, so MARKETPLACE must be off.

    Doing this in the project (instead of passing
    SWIFT_ACTIVE_COMPILATION_CONDITIONS=... on the xcodebuild command line) matters:
    a command-line value applies to *every* target and wipes out the widget
    extension's own "$(inherited) WIDGET_EXTENSION", which then breaks
    RefreshAllAppsWidgetIntent.swift ("cannot find 'RefreshAllAppsIntent'").
    """
    content = content.replace('SWIFT_ACTIVE_COMPILATION_CONDITIONS = "DEBUG MARKETPLACE";',
                              'SWIFT_ACTIVE_COMPILATION_CONDITIONS = "DEBUG $(inherited)";')
    content = content.replace('SWIFT_ACTIVE_COMPILATION_CONDITIONS = MARKETPLACE;',
                              'SWIFT_ACTIVE_COMPILATION_CONDITIONS = "$(inherited)";')
    return content


# Static libraries the app target needs but that the upstream project only lists in
# LIBRARY_SEARCH_PATHS. Verified against the device link step:
#   fragmentzip -> _fragmentzip_open/_close/_download_file
#   curl        -> _curl_easy_*
#   zlib        -> _inflate*, _crc32
REQUIRED_LDFLAGS = ["-lfragmentzip", "-lcurl", "-lz"]

# Apple ships no iOS linker stub for libcorecrypto, and AltSign's SRP needs the
# dylib. scripts/gen-corecrypto-tbd.py generates one; the app target links it for
# both iOS SDKs (symbols resolve from the dyld shared cache at launch).
CORECRYPTO_STUB = "$(SRCROOT)/Dependencies/libcorecrypto-ios.tbd"

# `-weak_library` on purpose: with a strong import, a missing dylib makes dyld refuse
# to launch the whole app ("Library not loaded"), which on a TrollStore build means
# reinstalling. Weak keeps the app usable; CorecryptoProbe reports the missing
# symbols and the diagnosis explains it.
CORECRYPTO_LINK = ["-weak_library", CORECRYPTO_STUB]

# Both keys are generated by this script, in both build configurations.
GENERATED_LDFLAG_KEYS = ["OTHER_LDFLAGS[sdk=iphoneos*]", "OTHER_LDFLAGS[sdk=iphonesimulator*]"]


def ensure_simulator_exclusions(content: str) -> str:
    """Exclude the device-only exploit engine from simulator builds (round 34).

    ClearSword's engine and post_exploit.c are meaningless on the simulator and would
    fail to build/link there. Rather than sprinkle #if through every file, they are
    excluded by name for the iphonesimulator SDK, and ke_glue.c provides refusing stubs
    for the three symbols the Swift layer references.

    Idempotent: any previously generated assignment is removed first, then re-added, so
    extending the list later cannot leave a stale duplicate behind.
    """
    key = "EXCLUDED_SOURCE_FILE_NAMES[sdk=iphonesimulator*]"
    marker = "\t\t\t\tPRODUCT_BUNDLE_IDENTIFIER = io.altstore.AltStore;"

    content = re.sub(
        r"\t\t\t\t\"" + re.escape(key) + r"\" = \(\n(?:\t\t\t\t\t[^\n]*\n)*?\t\t\t\t\);\n",
        "",
        content,
    )

    entries = "".join(f'\t\t\t\t\t"{name}",\n' for name in SIMULATOR_EXCLUDED_SOURCES)
    block = (f'\t\t\t\t"{key}" = (\n'
             '\t\t\t\t\t"$(inherited)",\n'
             + entries
             + "\t\t\t\t);\n")
    content = content.replace(marker, block + marker)

    occurrences = content.count(f'"{key}" = (')
    if occurrences != 2:
        raise SystemExit(f"internal error: {key} appears {occurrences} times (expected 2)")
    return content


def ensure_link_flags(content: str) -> str:
    """Make the AltStore app target link the vendored static libs + corecrypto stub."""
    marker = "\t\t\t\tPRODUCT_BUNDLE_IDENTIFIER = io.altstore.AltStore;"

    # Drop *every* previously generated assignment first, so the edit is idempotent
    # and can be extended with more flags later (a half-matching regex used to leave
    # a duplicate key behind, which silently kept the stale flag list).
    for key in GENERATED_LDFLAG_KEYS:
        content = re.sub(
            r"\t\t\t\t\"" + re.escape(key) + r"\" = \(\n(?:\t\t\t\t\t[^\n]*\n)*?\t\t\t\t\);\n",
            "",
            content,
        )

    flags = "".join(f'\t\t\t\t\t"{flag}",\n' for flag in REQUIRED_LDFLAGS)
    corecrypto = "".join(f'\t\t\t\t\t"{flag}",\n' for flag in CORECRYPTO_LINK)
    iosurface = "".join(f'\t\t\t\t\t"{flag}",\n' for flag in IOSURFACE_LINK)

    # Device-only static archives: the vendored .a files are arm64 *device* slices, so
    # linking them into an x86_64/arm64 simulator build fails. The code that needs them
    # (PatchAppOperation) is device-only as well.
    device = ("\t\t\t\t\"OTHER_LDFLAGS[sdk=iphoneos*]\" = (\n"
              '\t\t\t\t\t"$(inherited)",\n'
              + flags
              + corecrypto
              + iosurface
              + "\t\t\t\t);\n")

    # The corecrypto stub covers both iOS SDKs: the simulator resolves the same
    # install-name from the host's shared cache.
    simulator = ("\t\t\t\t\"OTHER_LDFLAGS[sdk=iphonesimulator*]\" = (\n"
                 '\t\t\t\t\t"$(inherited)",\n'
                 + corecrypto
                 + iosurface
                 + "\t\t\t\t);\n")

    content = content.replace(marker, device + simulator + marker)

    # A key must appear exactly as often as the app target has configurations.
    for key in GENERATED_LDFLAG_KEYS:
        occurrences = content.count(f'"{key}" = (')
        if occurrences != 2:
            raise SystemExit(f"internal error: {key} appears {occurrences} times (expected 2)")
    return content


# Xcode's `lastKnownFileType` per extension. The fork has one C++ translation unit
# (LdidCallGuard.cpp) because a C++ `catch` cannot live in a Swift or Objective-C file;
# it needs `-fexceptions` explicitly, since the app target does not set
# GCC_ENABLE_CPP_EXCEPTIONS.
FILE_TYPES = {
    ".swift": "sourcecode.swift",
    ".cpp": "sourcecode.cpp.cpp",
    ".mm": "sourcecode.cpp.objcpp",
    ".m": "sourcecode.c.objc",
    ".c": "sourcecode.c.c",
    ".h": "sourcecode.c.h",
}

COMPILER_FLAGS = {
    ".cpp": "-fexceptions",
    ".mm": "-fexceptions",
}


def quote(value: str) -> str:
    """Quote a pbxproj value when Xcode would require it."""
    if any(character in value for character in ' /@!$&*()+=,;:<>?[]{}|\\"\'^~`#'):
        escaped = value.replace("\\", "\\\\").replace('"', '\\"')
        return f'"{escaped}"'
    return value


def file_type(path: str) -> str:
    extension = "." + path.rsplit(".", 1)[-1] if "." in path.rsplit("/", 1)[-1] else ""
    return FILE_TYPES.get(extension, "sourcecode.swift")


def object_id(seed: str) -> str:
    """Stable 24-hex-character Xcode object id derived from the path."""
    digest = hashlib.sha1(("altstore-fork:" + seed).encode("utf-8")).hexdigest()
    return ("F0" + digest.upper())[:24]


def file_ref_id(path: str) -> str:
    return object_id("fileref:" + path)


def build_file_id(path: str) -> str:
    return object_id("buildfile:" + path)


def rewrite_group(content: str, children: list[tuple[str, str]]) -> str:
    """Regenerate the whole `Fork Additions` PBXGroup from SOURCES."""
    group_id = object_id("group:" + GROUP_NAME)

    existing = re.search(
        r"^\t\t" + group_id + r" /\* " + re.escape(GROUP_NAME) + r" \*/ = \{.*?^\t\t\};\n",
        content,
        flags=re.MULTILINE | re.DOTALL,
    )
    if existing:
        content = content[: existing.start()] + content[existing.end():]

    body = "".join(f"\t\t\t\t{ref} /* {name} */,\n" for ref, name in children)
    group_block = (
        f"\t\t{group_id} /* {GROUP_NAME} */ = {{\n"
        f"\t\t\tisa = PBXGroup;\n"
        f"\t\t\tchildren = (\n"
        f"{body}"
        f"\t\t\t);\n"
        # Quoted on purpose: the old-style plist parser used by Xcode does not
        # allow spaces in unquoted values ("Fork Additions" broke the whole file).
        f'\t\t\tname = "{GROUP_NAME}";\n'
        f'\t\t\tsourceTree = "<group>";\n'
        f"\t\t}};\n"
    )
    return content.replace("/* Begin PBXGroup section */",
                           "/* Begin PBXGroup section */\n" + group_block, 1)


def remove_files(content: str, paths: list[str]) -> str:
    for path in paths:
        name = path.rsplit("/", 1)[-1]
        content = re.sub(r"^\t\t[A-F0-9]{24} /\* " + re.escape(name) + r" in Sources \*/ = \{.*?\};\n",
                         "", content, flags=re.MULTILINE | re.DOTALL)
        content = re.sub(r"^\t\t[A-F0-9]{24} /\* " + re.escape(name) + r" \*/ = \{isa = PBXFileReference;.*?\};\n",
                         "", content, flags=re.MULTILINE | re.DOTALL)
        content = re.sub(r"^\t\t\t\t[A-F0-9]{24} /\* " + re.escape(name) + r" in Sources \*/,\n",
                         "", content, flags=re.MULTILINE)
        content = re.sub(r"^\t\t\t\t[A-F0-9]{24} /\* " + re.escape(name) + r" \*/,\n",
                         "", content, flags=re.MULTILINE)
    return content


def ensure_idevice_swift_package(content: str) -> str:
    """Link the local `Dependencies/IDeviceKit` package (`IDevice` product) into `AltStore` (idempotent)."""
    pkg_ref_id = object_id("localpkg:Dependencies/IDeviceKit")
    product_dep_id = object_id("pkgproduct:IDeviceKit:IDevice")
    build_file_id_pkg = object_id("buildfile:IDeviceKit:IDevice")

    # 1. XCLocalSwiftPackageReference section
    local_ref_entry = (
        f'\t\t{pkg_ref_id} /* XCLocalSwiftPackageReference "Dependencies/IDeviceKit" */ = {{\n'
        f'\t\t\tisa = XCLocalSwiftPackageReference;\n'
        f'\t\t\trelativePath = Dependencies/IDeviceKit;\n'
        f'\t\t}};\n'
    )
    if "/* Begin XCLocalSwiftPackageReference section */" not in content:
        section_block = (
            "\n/* Begin XCLocalSwiftPackageReference section */\n"
            + local_ref_entry
            + "/* End XCLocalSwiftPackageReference section */\n"
        )
        content = content.replace(
            "/* Begin XCRemoteSwiftPackageReference section */",
            section_block + "\n/* Begin XCRemoteSwiftPackageReference section */",
            1,
        )
    elif pkg_ref_id not in content:
        content = content.replace(
            "/* End XCLocalSwiftPackageReference section */",
            local_ref_entry + "/* End XCLocalSwiftPackageReference section */",
            1,
        )

    # 2. PBXProject packageReferences
    pkg_ref_comment = f'{pkg_ref_id} /* XCLocalSwiftPackageReference "Dependencies/IDeviceKit" */,'
    if pkg_ref_comment not in content:
        proj_match = re.search(
            r"(BFD247622284B9A500981D42 /\* Project object \*/ = \{.*?packageReferences = \(\n)(.*?)(\t\t\t\);)",
            content,
            flags=re.DOTALL,
        )
        if not proj_match:
            raise SystemExit("internal error: could not find PBXProject packageReferences")
        content = (
            content[: proj_match.end(2)]
            + f"\t\t\t\t{pkg_ref_comment}\n"
            + content[proj_match.start(3):]
        )

    # 3. XCSwiftPackageProductDependency
    product_dep_entry = (
        f"\t\t{product_dep_id} /* IDevice */ = {{\n"
        f"\t\t\tisa = XCSwiftPackageProductDependency;\n"
        f'\t\t\tpackage = {pkg_ref_id} /* XCLocalSwiftPackageReference "Dependencies/IDeviceKit" */;\n'
        f"\t\t\tproductName = IDevice;\n"
        f"\t\t}};\n"
    )
    if f"{product_dep_id} /* IDevice */ = {{" not in content:
        content = content.replace(
            "/* End XCSwiftPackageProductDependency section */",
            product_dep_entry + "/* End XCSwiftPackageProductDependency section */",
            1,
        )

    # 4. PBXBuildFile for Frameworks
    build_file_entry = (
        f"\t\t{build_file_id_pkg} /* IDevice in Frameworks */ = {{isa = PBXBuildFile; productRef = {product_dep_id} /* IDevice */; }};\n"
    )
    if f"{build_file_id_pkg} /* IDevice in Frameworks */" not in content:
        content = content.replace(
            "/* End PBXBuildFile section */",
            build_file_entry + "/* End PBXBuildFile section */",
            1,
        )

    # 5. AltStore PBXNativeTarget packageProductDependencies
    target_dep_line = f"{product_dep_id} /* IDevice */,"
    if target_dep_line not in content:
        target_match = re.search(
            r"(BFD247692284B9A500981D42 /\* AltStore \*/ = \{.*?packageProductDependencies = \(\n)(.*?)(\t\t\t\);)",
            content,
            flags=re.DOTALL,
        )
        if not target_match:
            raise SystemExit("internal error: could not find AltStore packageProductDependencies")
        content = (
            content[: target_match.end(2)]
            + f"\t\t\t\t{target_dep_line}\n"
            + content[target_match.start(3):]
        )

    # 6. AltStore PBXFrameworksBuildPhase (BFD247672284B9A500981D42)
    fw_line = f"{build_file_id_pkg} /* IDevice in Frameworks */,"
    if fw_line not in content:
        fw_match = re.search(
            r"(BFD247672284B9A500981D42 /\* Frameworks \*/ = \{\n\t\t\tisa = PBXFrameworksBuildPhase;\n\t\t\tbuildActionMask = \d+;\n\t\t\tfiles = \(\n)(.*?)(\t\t\t\);)",
            content,
            flags=re.DOTALL,
        )
        if not fw_match:
            raise SystemExit("internal error: could not find AltStore Frameworks build phase")
        content = (
            content[: fw_match.end(2)]
            + f"\t\t\t\t{fw_line}\n"
            + content[fw_match.start(3):]
        )

    return content


def sources_phase_id(content: str) -> str | None:
    target = re.search(
        rf"/\* {TARGET_NAME} \*/ = \{{\n\t\t\tisa = PBXNativeTarget;.*?buildPhases = \((.*?)\);",
        content,
        flags=re.DOTALL,
    )
    if not target:
        return None
    phases = re.findall(r"([A-F0-9]{24}) /\* Sources \*/", target.group(1))
    return phases[0] if phases else None


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--verify", action="store_true")
    parser.add_argument("--remove", action="append", default=[])
    args = parser.parse_args()

    with open(PROJECT, encoding="utf-8") as handle:
        content = handle.read()

    if args.remove:
        content = remove_files(content, args.remove)

    group_children: list[tuple[str, str]] = []
    missing_build_files: list[tuple[str, str]] = []

    for path in SOURCES:
        name = path.rsplit("/", 1)[-1]
        ref = file_ref_id(path)
        build = build_file_id(path)
        group_children.append((ref, name))

        if f"{ref} /* {name} */ = {{isa = PBXFileReference" not in content:
            file_reference = (
                f"\t\t{ref} /* {name} */ = {{isa = PBXFileReference; lastKnownFileType = {file_type(path)}; "
                # Xcode's plist dialect requires quotes around values containing spaces;
                # "AltStore/Intents/App Intents/RefreshAppIntent.swift" is the first such path
                # in this fork, and an unquoted one makes the whole project unparseable
                # (pbxproj-lint: "missing semicolon after value for key 'path'").
                f"name = {quote(name)}; path = {quote(path)}; sourceTree = SOURCE_ROOT; }};\n"
            )
            content = content.replace("/* End PBXFileReference section */",
                                      file_reference + "/* End PBXFileReference section */", 1)

        if f"{build} /* {name} in Sources */ = {{isa = PBXBuildFile" not in content:
            extension = "." + path.rsplit(".", 1)[-1]
            flags = COMPILER_FLAGS.get(extension)
            settings = f'settings = {{COMPILER_FLAGS = "{flags}"; }}; ' if flags else ""
            build_reference = (
                f"\t\t{build} /* {name} in Sources */ = {{isa = PBXBuildFile; fileRef = {ref} /* {name} */; {settings}}};\n"
            )
            content = content.replace("/* End PBXBuildFile section */",
                                      build_reference + "/* End PBXBuildFile section */", 1)

        if f"{build} /* {name} in Sources */," not in content:
            missing_build_files.append((build, name))

    content = rewrite_group(content, group_children)
    content = ensure_target_minimums(content)
    content = ensure_no_marketplace_condition(content)
    content = ensure_link_flags(content)
    content = ensure_simulator_exclusions(content)
    content = ensure_idevice_swift_package(content)

    if missing_build_files:
        phase_id = sources_phase_id(content)
        if not phase_id:
            print("error: could not locate the AltStore Sources build phase", file=sys.stderr)
            return 2

        phase = re.search(
            rf"{phase_id} /\* Sources \*/ = \{{\n\t\t\tisa = PBXSourcesBuildPhase;\n\t\t\tbuildActionMask = \d+;\n\t\t\tfiles = \(\n",
            content,
        )
        if not phase:
            print("error: could not parse the Sources phase body", file=sys.stderr)
            return 2

        additions = "".join(f"\t\t\t\t{build} /* {name} in Sources */,\n" for build, name in missing_build_files)
        content = content[: phase.end()] + additions + content[phase.end():]

    if not args.verify:
        with open(PROJECT, "w", encoding="utf-8") as handle:
            handle.write(content)

    # --------------------------------------------------------------- verification
    problems: list[str] = []
    for path in SOURCES:
        name = path.rsplit("/", 1)[-1]
        ref = file_ref_id(path)
        build = build_file_id(path)

        if f"{ref} /* {name} */ = {{isa = PBXFileReference" not in content:
            problems.append(f"{path}: missing PBXFileReference entry")
        if f"{build} /* {name} in Sources */ = {{isa = PBXBuildFile" not in content:
            problems.append(f"{path}: missing PBXBuildFile entry")
        if f"{build} /* {name} in Sources */," not in content:
            problems.append(f"{path}: not in the {TARGET_NAME} Sources build phase")
        if f"{ref} /* {name} */," not in content:
            problems.append(f"{path}: not listed in the {GROUP_NAME} group")

    for target, version in TARGET_MINIMUM_OVERRIDES.items():
        if f"IPHONEOS_DEPLOYMENT_TARGET = {version};" not in content:
            problems.append(f"target {target}: missing IPHONEOS_DEPLOYMENT_TARGET = {version}")

    for flag in REQUIRED_LDFLAGS:
        if content.count(f'"{flag}",') < 2:
            problems.append(f"project.pbxproj: {flag} missing from the app target's OTHER_LDFLAGS[sdk=iphoneos*]")

    if "MARKETPLACE;" in content or '"DEBUG MARKETPLACE"' in content:
        problems.append("project.pbxproj: MARKETPLACE compilation condition is still enabled")

    if "IPHONEOS_DEPLOYMENT_TARGET = 16.0;" not in content:
        problems.append("project.pbxproj: IPHONEOS_DEPLOYMENT_TARGET is not 16.0")

    pkg_ref_id = object_id("localpkg:Dependencies/IDeviceKit")
    product_dep_id = object_id("pkgproduct:IDeviceKit:IDevice")
    build_file_id_pkg = object_id("buildfile:IDeviceKit:IDevice")
    if f"{pkg_ref_id} /* XCLocalSwiftPackageReference \"Dependencies/IDeviceKit\" */" not in content:
        problems.append("project.pbxproj: missing XCLocalSwiftPackageReference for Dependencies/IDeviceKit")
    if f"{product_dep_id} /* IDevice */," not in content:
        problems.append("project.pbxproj: IDevice missing from AltStore packageProductDependencies")
    if f"{build_file_id_pkg} /* IDevice in Frameworks */," not in content:
        problems.append("project.pbxproj: IDevice missing from AltStore Frameworks build phase")

    if problems:
        print(f"{len(problems)} project problem(s):", file=sys.stderr)
        for problem in problems:
            print("  " + problem, file=sys.stderr)
        return 1

    state = "verified" if args.verify else "patched"
    print(f"{TARGET_NAME} target {state}: {len(SOURCES)} fork source files are compiled.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
