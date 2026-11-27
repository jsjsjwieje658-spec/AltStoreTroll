#!/usr/bin/env python3
"""
scripts/gen-corecrypto-tbd.py — generate the iOS linker stub for libcorecrypto.

Why this file has to exist
--------------------------
AltSign's SRP (GSAContext.swift) calls Apple's private-but-present
`libcorecrypto` functions (`ccsrp_client_start_authentication`, `ccsha256_di`,
`ccpbkdf2_hmac`, `cchmac*`, `ccaes_*`, …). On macOS the Xcode SDK ships a stub
for it (`usr/lib/system/libcorecrypto.tbd`) — that is the one the project already
links for AltServer. On iOS the dylib is in the dyld shared cache at
`/usr/lib/system/libcorecrypto.dylib` (re-exported by libSystem) but **the iOS SDK
ships no stub**, so nothing can link against it out of the box.

Without a stub, the only way to make the iOS build link is to compile AltSign
with `MARKETPLACE` defined — and in that mode every SRP entry point is stubbed to
`nil`:

    func makeAKey() -> Data? {
        #if MARKETPLACE
        return nil            // ← no SRP at all
        #else
        …real KDF / SRP math…
        #endif
    }

`GSAContext.start()` then returns nil and `ALTAppleAPI.authenticate` throws
`ALTAppleAPIErrorAuthenticationHandshakeFailed` (3020) **before it ever talks to
Apple**. That was the fork's sign-in bug: instant "Failed to perform
authentication handshake with server.", no network traffic, nothing in the
diagnosis log, and no anisette provider could ever change it.

So: keep AltSign's real SRP (the submodule points at the `ios14` branch, whose
`Package.swift` has no `MARKETPLACE` define) and give the iOS target a stub to
link against. The stub only declares symbol names; the code and the dylib stay
Apple's, resolved from the shared cache at launch.

Usage
-----
    python3 scripts/gen-corecrypto-tbd.py            # write the stub
    python3 scripts/gen-corecrypto-tbd.py --check     # verify it is up to date
"""

from __future__ import annotations

import argparse
import glob
import os
import re
import sys

# The dylib path on the device (dyld shared cache). Same path as macOS; *not*
# /usr/lib/libcorecrypto.dylib, which does not exist on iOS.
INSTALL_NAME = "/usr/lib/system/libcorecrypto.dylib"

TARGETS = ["arm64-ios", "arm64e-ios", "arm64-ios-simulator", "x86_64-ios-simulator"]

DEFAULT_OUTPUT = os.path.join("Dependencies", "libcorecrypto-ios.tbd")

# AltSign moved corecrypto to Dependencies/altcrypto on the newer branches; accept both.
HEADER_GLOBS = [
    os.path.join("Dependencies", "AltSign", "Dependencies", "corecrypto", "include", "corecrypto", "*.h"),
    os.path.join("Dependencies", "AltSign", "Dependencies", "altcrypto", "include", "corecrypto", "*.h"),
]

# Function-like identifiers that are macros or Swift helpers rather than libcorecrypto
# exports. Listing them would be harmless for the linker, but a clean stub is easier
# to diff and to reason about.
EXCLUDED = {
    "ccdigest_update",
    "ccn_n",
    "ccn_n0",
    "cczp_prime",
}


def strip_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    text = re.sub(r"//[^\n]*", "", text)
    return text


def symbols_from_headers(paths: list[str]) -> list[str]:
    names: set[str] = set()

    for path in paths:
        with open(path, "r", errors="replace") as handle:
            text = strip_comments(handle.read())

        # #define lines are macros, not exported functions.
        text = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))

        for match in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(", text):
            name = match.group(1)
            if not (name.startswith("cc") or name.startswith("SRP_")):
                continue
            if name.startswith("cc_"):
                # cc_clear / cc_cmp_safe & friends are real exports, keep them.
                pass
            if name in EXCLUDED:
                continue
            names.add(name)

    return sorted("_" + name for name in names)


def render(symbols: list[str]) -> str:
    lines = [
        "--- !tapi-tbd",
        "tbd-version: 4",
        "targets: [ %s ]" % ", ".join(TARGETS),
        "install-name: '%s'" % INSTALL_NAME,
        "current-version: 1.0",
        "compatibility-version: 1.0",
        "exports:",
        "  - targets: [ %s ]" % ", ".join(TARGETS),
        "    symbols: [",
    ]
    lines += ["        %s," % symbol for symbol in symbols]
    lines += ["    ]", "...", ""]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=".", help="repository root")
    parser.add_argument("--output", default=DEFAULT_OUTPUT, help="stub path (relative to root)")
    parser.add_argument("--check", action="store_true", help="fail when the stub is missing or stale")
    arguments = parser.parse_args()

    headers: list[str] = []
    for pattern in HEADER_GLOBS:
        headers.extend(sorted(glob.glob(os.path.join(arguments.root, pattern))))

    output_path = os.path.join(arguments.root, arguments.output)

    if not headers:
        if arguments.check and os.path.exists(output_path):
            print("✓ %s present (corecrypto headers not checked out, stub not re-verified)" % arguments.output)
            return 0
        print("ERROR: corecrypto headers not found — is the AltSign submodule checked out?", file=sys.stderr)
        print("       looked for: %s" % ", ".join(HEADER_GLOBS), file=sys.stderr)
        return 1

    symbols = symbols_from_headers(headers)
    required = {
        "_ccsrp_client_start_authentication",
        "_ccsrp_client_process_challenge",
        "_ccsrp_client_verify_session",
        "_ccsrp_get_session_key",
        "_ccpbkdf2_hmac",
        "_ccsha256_di",
    }
    missing = sorted(required - set(symbols))
    if missing:
        print("ERROR: %d required symbol(s) missing from the stub: %s" % (len(missing), ", ".join(missing)), file=sys.stderr)
        return 1

    rendered = render(symbols)

    if arguments.check:
        if not os.path.exists(output_path):
            print("ERROR: %s does not exist (run scripts/gen-corecrypto-tbd.py)" % arguments.output, file=sys.stderr)
            return 1
        with open(output_path, "r") as handle:
            current = handle.read()
        if current != rendered:
            print("ERROR: %s is stale (run scripts/gen-corecrypto-tbd.py)" % arguments.output, file=sys.stderr)
            return 1
        print("✓ %s is up to date (%d symbols)" % (arguments.output, len(symbols)))
        return 0

    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    with open(output_path, "w") as handle:
        handle.write(rendered)

    print("✓ wrote %s (%d symbols, install-name %s)" % (arguments.output, len(symbols), INSTALL_NAME))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
