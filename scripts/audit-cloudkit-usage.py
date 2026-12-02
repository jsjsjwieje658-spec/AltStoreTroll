#!/usr/bin/env python3
"""
scripts/audit-cloudkit-usage.py — CKContainer may only be built behind the guard.

Round 33. AltStore-2026-12-02-115855.ips: the app aborted 2.1 s after launch on a
re-signed sideload (team SXZRE8S42M, iOS 16.7.16). `iCloudAPI` built its containers as
stored properties:

    static let shared = iCloudAPI()
    private let sourcesContainer = CKContainer(identifier: "iCloud.io.altstore.…")

so the first touch ran CloudKit inside a dispatch_once. Without the iCloud entitlements
CKContainer raises an Objective-C exception; Swift cannot catch it, and inside a
dispatch_once it goes straight to std::terminate → abort. The `do/catch` in
FetchSourceOperation.updateFediverseMetadata never ran.

The invariant this enforces:
  * every `CKContainer(` construction goes through ALTObjCExceptionGuard.catchingBlock;
  * it happens in exactly one place (iCloudAPI.container(_:)), never in a stored
    property or a global initializer, so no dispatch_once can ever contain it.

A guard that cannot fail is worthless, so this exits non-zero on any violation.
"""

from __future__ import annotations

import os
import re
import sys

ROOTS = ["AltStore", "AltStoreCore", "AltBackup"]
ALLOWED_FILE = "AltStore/Fediverse/iCloudAPI.swift"
GUARD_HEADER = "AltStore/Fediverse/ALTObjCExceptionGuard.h"

# The Swift spelling is pinned by NS_SWIFT_NAME in the header. Matched with a regex, not
# a substring: "ALTObjCExceptionGuard.catching" is a prefix of the *wrong* spelling
# "…catchingBlock", so a plain `in` test would let the broken call pass.
GUARD_CALL = re.compile(r"ALTObjCExceptionGuard\s*\.\s*catching\s*[({]")
SWIFT_NAME_PIN = "NS_SWIFT_NAME(catching(_:))"
# The ObjC selector spelling, which the clang importer marks obsoleted in Swift 3.
OBSOLETE_SWIFT_CALL = re.compile(r"ALTObjCExceptionGuard\s*\.\s*catchingBlock\b")

# A stored property or a global initialised directly from CKContainer — the exact shape
# that put CloudKit inside a dispatch_once.
STORED_PROPERTY = re.compile(r"^\s*(?:private\s+|public\s+|internal\s+|fileprivate\s+)?"
                             r"(?:static\s+)?(?:let|var)\s+\w+\s*(?::[^=]+)?=\s*CKContainer\s*\(")


def swift_files():
    for root in ROOTS:
        for directory, _dirs, files in os.walk(root):
            for name in sorted(files):
                if name.endswith(".swift"):
                    yield os.path.join(directory, name)


def main() -> int:
    problems = []
    constructions = []

    for path in swift_files():
        with open(path, encoding="utf-8") as handle:
            lines = handle.readlines()

        for number, line in enumerate(lines, start=1):
            if "CKContainer(" not in line and "CKContainer.init(" not in line:
                continue
            stripped = line.strip()
            if stripped.startswith("//") or stripped.startswith("*"):
                continue

            constructions.append(f"{path}:{number}")

            if STORED_PROPERTY.match(line):
                problems.append(f"{path}:{number}: CKContainer built in a stored property / global "
                                f"initializer — that runs inside dispatch_once and aborts the app "
                                f"when the entitlement is missing")

            if path != ALLOWED_FILE:
                problems.append(f"{path}:{number}: CKContainer constructed outside {ALLOWED_FILE}")
            elif not GUARD_CALL.search(line):
                problems.append(f"{path}:{number}: CKContainer constructed without "
                                f"ALTObjCExceptionGuard.catching {{ … }}")

        # The ObjC selector name must never be used from Swift: the importer prunes the
        # trailing "Block" and marks the old spelling obsoleted in Swift 3 (a hard error,
        # which is what failed CI run 46816118671).
        for number, line in enumerate(lines, start=1):
            if line.strip().startswith("//"):
                continue
            if OBSOLETE_SWIFT_CALL.search(line):
                problems.append(f"{path}:{number}: 'catchingBlock' is obsoleted in Swift; "
                                f"the importer renames it to 'catching(_:)' — use "
                                f"ALTObjCExceptionGuard.catching {{ … }}")

    # The guard itself must exist and be compiled, or the call above would not build.
    for required in ["AltStore/Fediverse/ALTObjCExceptionGuard.h",
                     "AltStore/Fediverse/ALTObjCExceptionGuard.m"]:
        if not os.path.exists(required):
            problems.append(f"{required}: missing")

    with open("AltStore.xcodeproj/project.pbxproj", encoding="utf-8") as handle:
        project = handle.read()
    if "ALTObjCExceptionGuard.m in Sources" not in project:
        problems.append("project.pbxproj: ALTObjCExceptionGuard.m is not in the Sources build phase")

    with open("AltStore/AltStore-Bridging-Header.h", encoding="utf-8") as handle:
        if "ALTObjCExceptionGuard.h" not in handle.read():
            problems.append("AltStore-Bridging-Header.h: ALTObjCExceptionGuard.h is not imported")

    # The Swift name must be pinned, not left to the importer's heuristics: that is the
    # difference between a name that survives a clang upgrade and one that silently moves.
    with open(GUARD_HEADER, encoding="utf-8") as handle:
        if SWIFT_NAME_PIN not in handle.read():
            problems.append(f"{GUARD_HEADER}: the guard method must declare {SWIFT_NAME_PIN} "
                            f"so the Swift spelling cannot drift with importer heuristics")

    # The gate logic must stay in ForkKit so `swift test` covers it.
    if not os.path.exists("AltStore/ForkKit/Support/CloudKitAvailability.swift"):
        problems.append("AltStore/ForkKit/Support/CloudKitAvailability.swift: missing")

    if problems:
        print(f"audit-cloudkit-usage: {len(problems)} problem(s):", file=sys.stderr)
        for problem in problems:
            print("  " + problem, file=sys.stderr)
        return 1

    print(f"audit-cloudkit-usage: OK — {len(constructions)} CKContainer construction(s), "
          f"all behind ALTObjCExceptionGuard.catching in {ALLOWED_FILE}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
