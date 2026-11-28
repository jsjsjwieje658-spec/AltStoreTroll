#!/usr/bin/env python3
"""Fail if any Swift source force-unwraps an application-group value again.

Why this exists
---------------
`AltStore-2026-11-28-095910.ips` was an EXC_BREAKPOINT / SIGTRAP whose top frame was
`one-time initialization function for altstore`, i.e. this line in
`AltStoreCore/Extensions/HTTPCookieStorage+AltStore.swift`:

    static let altstore = HTTPCookieStorage.sharedCookieStorage(
        forGroupContainerIdentifier: Bundle.main.altstoreAppGroup!)

Upstream's comment said that "should never crash for valid AltStore PAL + Classic
builds" — true only for builds signed with a profile that provisions the application
group container. A TrollStore install has no such container, so the `!` trapped inside
`dispatch_once` and the whole app died on the first app install
(`DownloadAppOperation.init` → `URLSessionConfiguration.sharedCookies`).

The fix is a guarded fallback; this script keeps the guard in place, because the
failure mode is a crash on a device with a symbol-less report, not a compile error.
"""

from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

# Patterns that trap when the app group / its container does not exist.
PATTERNS = [
    ("altstoreAppGroup force-unwrap", re.compile(r"altstoreAppGroup\s*!(?!=)")),
    ("appGroups force-unwrap", re.compile(r"appGroups\s*!(?!=)")),
    ("app-group container force-unwrap",
     re.compile(r"containerURL\(forSecurityApplicationGroupIdentifier:[^)]*\)\s*!(?!=)")),
    ("shared cookie storage force-unwrapped result",
     re.compile(r"sharedCookieStorage\(forGroupContainerIdentifier:[^)]*\)\s*!(?!=)")),
]

SEARCH_ROOTS = ["AltStore", "AltStoreCore", "AltBackup"]


def main() -> int:
    findings: list[str] = []
    scanned = 0

    for root in SEARCH_ROOTS:
        base = ROOT / root
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*.swift")):
            scanned += 1
            for number, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                code = line.split("//", 1)[0]
                for label, pattern in PATTERNS:
                    if pattern.search(code):
                        findings.append(f"{path.relative_to(ROOT)}:{number}: {label}: {line.strip()}")

    print(f"audit-appgroup-unwraps: scanned {scanned} Swift files under {', '.join(SEARCH_ROOTS)}")

    if findings:
        print("\nApplication-group force-unwraps are not allowed (they trap on TrollStore builds):\n")
        for finding in findings:
            print("  " + finding)
        print("\nUse `guard let appGroup = Bundle.main.altstoreAppGroup else { ... fallback ... }`.")
        return 1

    print("audit-appgroup-unwraps: OK, no unguarded app-group access")
    return 0


if __name__ == "__main__":
    sys.exit(main())
