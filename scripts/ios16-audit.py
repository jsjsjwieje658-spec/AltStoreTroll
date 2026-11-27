#!/usr/bin/env python3
"""
scripts/ios16-audit.py — evidence for the iOS 16 port.

Scans the AltStore target sources for two classes of problem:

1. Unavailable-API usage that is NOT wrapped in an availability check or a
   `#if MARKETPLACE` block (MarketplaceKit only exists on iOS 17.4+).
2. iOS 17-only SwiftUI APIs that were introduced after the new deployment
   target (16.0), so a downgrade is real and not just a build-setting change.

It is deliberately conservative: it prints file:line + why, and returns a
non-zero exit code when it finds something, so CI can gate on it.

Usage:
    python3 scripts/ios16-audit.py [--root .]
"""

from __future__ import annotations

import argparse
import os
import re
import sys

# Identifiers that require iOS 17.4+ (MarketplaceKit / marketplace features).
MARKETPLACE_IDENTIFIERS = [
    "AppMarketplace",
    "AppTracker",
    "AppLibrary",
    "MarketplaceKitError",
    "AppleItemID",
    "InstallConfiguration",
    "MarketplaceSceneDelegate",
    "MarketplaceDisplayOption",
    "PendingAppInstall",
    "CommissionManager",
    "InstallMarketplaceAppViewController",
]

# Files that are marketplace-only: they are excluded from the iOS 16 profile via
# EXCLUDED_SOURCE_FILE_NAMES (see docs/IOS16_COMPAT.md), so references from them
# do not matter.
MARKETPLACE_ONLY_FILES = {
    "AppMarketplace.swift",
    "AppTracker.swift",
    "InstallMarketplaceAppViewController.swift",
    "CommissionManager.swift",
    "InstallationError.swift",
    "PendingAppInstall.swift",
    "VerifyAppPledgeOperation.swift",
    "AltMarketplace.swift",
    "InstallAppRequest.swift",
    "HTTPHeader.swift",
}

# iOS 17-only APIs and their iOS-16-safe replacements.
IOS17_SWIFTUI_APIS = {
    "ContentUnavailableView": "use AltContentUnavailableView (AltStore/Components/AltContentUnavailableView.swift)",
    "@Observable": "use ObservableObject + @Published (or @available(iOS 17.4, *))",
    ".containerBackground(": "guard with #available or use widgetBackground(_:)",
    ".scrollClipDisabled": "not available on iOS 16",
    ".symbolEffect": "not available on iOS 16",
    ".contentMargins(": "not available on iOS 16 (widgets only, guard it)",
    ".safeAreaPadding": "not available on iOS 16",
    ".scrollTargetBehavior": "not available on iOS 16",
}

MARKETPLACE_IMPORT = re.compile(r"^\s*import MarketplaceKit\b")
TOP_LEVEL_DECL = re.compile(
    r"^(?:public |internal |private |fileprivate |final |nonisolated |@objc(?:\([^)]*\))?\s)*"
    r"(?:class|struct|extension|actor|enum|protocol)\s+\w+"
)

# Two-parameter onChange (iOS 17) — detected separately because it is a closure shape.
TWO_PARAM_ONCHANGE = re.compile(r"\.onChange\(of:\s*[^)]*\)\s*\{\s*(\w+)\s*,\s*(\w+)\s+in")

SKIP_DIRS = {".git", "Pods", "Dependencies", "build", "DerivedData"}


def iter_swift_files(root: str):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for filename in filenames:
            if filename.endswith(".swift"):
                yield os.path.join(dirpath, filename)


def lines_inside_marketplace_ifdef(lines: list[str]) -> set[int]:
    """Indices of lines that are inside `#if MARKETPLACE` (compiled out in this fork)."""
    inside: set[int] = set()
    depth = 0
    for index, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith("#if"):
            if "MARKETPLACE" in stripped:
                depth += 1
                continue
            if depth:
                depth += 1
            continue
        if stripped.startswith("#endif") and depth:
            depth -= 1
            continue
        if depth:
            inside.add(index)
    return inside


def availability_context(lines: list[str], index: int) -> bool:
    """True when the line at `index` is inside an #if MARKETPLACE or an
    `#available` guard in the enclosing 40 lines / the same brace scope."""
    window = lines[max(0, index - 40):index + 1]
    for line in reversed(window):
        stripped = line.strip()
        if stripped.startswith("#if MARKETPLACE"):
            return True
        # Only guards for 17+ count; an `#available(iOS 15, *)` says nothing
        # about whether the MarketplaceKit/iOS 17 branch is safe.
        guard_pattern = re.compile(r"(#available|@available|#unavailable)\((iOS |iOSApplicationExtension )?(17|18|26)")
        if guard_pattern.search(stripped):
            return True
        if re.match(r"(func|var|class|struct|extension|actor)\s", stripped):
            # An `@available` attribute may sit a few lines above the declaration
            # that starts the scope (e.g. `@available(iOS 17.4, *)\nextension ...`).
            preamble = lines[max(0, index - 6):index]
            if any("@available(iOS 17" in candidate or "@available(iOS 18" in candidate for candidate in preamble):
                return True
            break
    return False


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default=".")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()

    findings: list[str] = []

    for path in iter_swift_files(args.root):
        filename = os.path.basename(path)

        with open(path, encoding="utf-8", errors="replace") as handle:
            lines = handle.read().splitlines()

        # Files that import MarketplaceKit compile at a 16.0 minimum in this fork,
        # so *every* top-level declaration in them must be gated with
        # @available(iOS 17.4, *). Extensions are the classic miss: the class is
        # annotated but `extension Foo { ... }` further down is not.
        if filename in MARKETPLACE_ONLY_FILES and any(MARKETPLACE_IMPORT.match(line) for line in lines):
            # Split the file into top-level declaration blocks, then only complain
            # about blocks that actually mention a MarketplaceKit type. A plain
            # `import MarketplaceKit` in a file whose declarations never touch it
            # (VerifyAppPledgeOperation, for example) is harmless at iOS 16.
            disabled = lines_inside_marketplace_ifdef(lines)
            decl_starts = [i for i, line in enumerate(lines)
                           if line and line[0] not in " \t/" and TOP_LEVEL_DECL.match(line)]
            for position, start in enumerate(decl_starts):
                end = decl_starts[position + 1] if position + 1 < len(decl_starts) else len(lines)
                block = "\n".join(
                    line for offset, line in enumerate(lines[start:end], start=start)
                    if offset not in disabled
                )
                if not any(identifier in block for identifier in MARKETPLACE_IDENTIFIERS):
                    continue
                preamble = "\n".join(lines[max(0, start - 3):start])
                if re.search(r"@available\(iOS (17|18|19|26)", preamble):
                    continue
                findings.append(
                    f"{path}:{start + 1}: declaration uses MarketplaceKit types and needs "
                    "@available(iOS 17.4, *)"
                )

        if filename in MARKETPLACE_ONLY_FILES:
            continue

        for index, line in enumerate(lines):
            stripped = line.strip()
            if stripped.startswith("//") or stripped.startswith("///"):
                continue

            for identifier in MARKETPLACE_IDENTIFIERS:
                if identifier not in line:
                    continue
                if availability_context(lines, index):
                    continue
                findings.append(f"{path}:{index + 1}: {identifier} used without an availability guard")

            for api, hint in IOS17_SWIFTUI_APIS.items():
                # Word-boundary match so `AltContentUnavailableView` does not
                # look like `ContentUnavailableView`.
                pattern = r"(?<![A-Za-z0-9_])" + re.escape(api) + r"\b"
                if not re.search(pattern, line):
                    continue
                if availability_context(lines, index):
                    continue
                findings.append(f"{path}:{index + 1}: {api} is iOS 17+ ({hint})")

            if TWO_PARAM_ONCHANGE.search(line) and not availability_context(lines, index):
                findings.append(f"{path}:{index + 1}: two-parameter onChange is iOS 17+ (use the single-parameter closure)")

    if findings:
        print(f"{len(findings)} potential iOS 16 blocker(s):\n")
        for finding in findings:
            print("  " + finding)
        print("\nFix each site, or add it to MARKETPLACE_ONLY_FILES / wrap it in #available.")
        return 1

    print("No unguarded iOS 17-only API usage found.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
