#!/usr/bin/env python3
"""Fail if any Swift source asks the vendored ldid to do something it asserts on.

Background
----------
ldid's `main` reads each argument with `stat()` and dispatches on the file type:

    if (S_ISDIR(info.st_mode)) {
        _assert(flag_S);                     // ldid.cpp:3464
        ...
    } else if (flag_S || flag_r) {
        ...
        if (flag_e) { _assert(signature != NULL); ... }   // ldid.cpp:3563

With `__EXCEPTIONS` (how AltSign compiles it) `_assert` throws `std::runtime_error`. Swift
cannot catch a C++ exception, so an assert is not "an error message" — it is
`std::terminate` → `abort()` and the whole app dies. That is AltStore-2026-11-28-101915.ips:

    libc++abi: terminating due to uncaught exception of type std::runtime_error:
    ldid.cpp(3464): _assert(): flag_S

caused by `ldid -e SomeApp.app` (a directory with no `-S`).

Two things are therefore banned:
  * calling ldid with a bundle/directory path and a flag other than -S/-r (the directory
    branch only accepts those);
  * `-e`/`-q` at all, because they assert on an unsigned Mach-O.

`LdidCallGuard` (a C++ `catch` around ldid's main) makes such a call survivable, but it
should never be reached: read entitlements with `MachOEntitlements` instead.
"""

from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SEARCH_ROOTS = ["AltStore", "AltStoreCore"]

BANNED = [
    ("entitlements dumped with ldid -e (asserts on directories and on unsigned binaries)",
     re.compile(r'"ldid"\s*,\s*"-e"')),
    ("code directory dumped with ldid -q (same _assert(signature != NULL) hazard)",
     re.compile(r'"ldid"\s*,\s*"-q"')),
    ("ldid called on a directory without -S", re.compile(r"fakesign[^\n]*-r\b")),
]

REQUIRED = [
    ("the C++ guard must stay in front of ldid",
     "AltStore/EmbeddedServer/LdidCallGuard.cpp",
     re.compile(r"ALTLdidInvoke\(")),
    # `-S<file>` wrote the entitlements file inline and cleaned it up with a `defer` scoped to
    # the `if` that wrote it, so ldid ran against a deleted path:
    # `ldid.cpp(1306): _assert(): errno=2` (build 2026-11-28-ldid-guard). The plan owns the file.
    ("LocalFakesigner must build its arguments through FakesignPlan",
     "AltStore/EmbeddedServer/LocalFakesigner.swift",
     re.compile(r"FakesignPlan\(bundleURL:")),
    # Round 12 (log.zip-7): ldid alone is not installable — installd answers 0xe800801c because
    # an ad-hoc signature has no certificate chain. TrollStore's helper adds the fake root
    # certificate (CoreTrust bypass) and registers the app as System; its argv and exit-code
    # table must come from the plan, not from ad-hoc strings.
    ("TrollStoreHelperRunner must spawn the plan's argv, not one built inline",
     "AltStore/EmbeddedServer/TrollStoreHelperRunner.swift",
     re.compile(r"arguments: plan\.arguments")),
    ("TrollStoreHelperPlan must be built by LocalAppInstaller (paths + exit-code table)",
     "AltStore/EmbeddedServer/LocalAppInstaller.swift",
     re.compile(r"TrollStoreHelperPlan\(helperURL:")),
    ("LocalAppInstaller must try TrollStore's helper before falling back to ldid",
     "AltStore/EmbeddedServer/LocalAppInstaller.swift",
     re.compile(r"TrollStoreHelperRunner\.locateHelper\(\)")),
]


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
                for label, pattern in BANNED:
                    if pattern.search(code):
                        findings.append(f"{path.relative_to(ROOT)}:{number}: {label}: {line.strip()}")

    for label, relative, pattern in REQUIRED:
        path = ROOT / relative
        if not path.is_file() or not pattern.search(path.read_text(encoding="utf-8", errors="replace")):
            findings.append(f"{relative}: {label}")

    # Every call site must go through the guard rather than calling the dlsym'd pointer.
    swift_call_sites = list((ROOT / "AltStore").rglob("*.swift"))
    for path in swift_call_sites:
        for number, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            code = line.split("//", 1)[0]
            if re.search(r"\bfunction\(\s*Int32\(arguments\.count\)", code):
                findings.append(f"{path.relative_to(ROOT)}:{number}: ldid's main is called directly; use ALTLdidInvoke")

    print(f"audit-ldid-usage: scanned {scanned} Swift files under {', '.join(SEARCH_ROOTS)}")

    if findings:
        print("\nldid assertions terminate the process, so these are not allowed:\n")
        for finding in findings:
            print("  " + finding)
        return 1

    print("audit-ldid-usage: OK, ldid is only called through LdidCallGuard with safe arguments")
    return 0


if __name__ == "__main__":
    sys.exit(main())
