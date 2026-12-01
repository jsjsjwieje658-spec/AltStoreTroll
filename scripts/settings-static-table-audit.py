#!/usr/bin/env python3
"""
scripts/settings-static-table-audit.py — static-table row/cell invariant check.

Settings is a **static** `UITableViewController` backed by `Settings.storyboard`
(`SettingsViewController.tableView(_:numberOfRowsInSection:)` is overridden for a few
sections, everything else falls through to UIKit's static data source).

That combination has one fatal rule:

    the number of rows advertised for a section must never exceed the number of
    <tableViewCell> entries the storyboard has for that section.

A static table's `heightForRowAt` goes straight to UIKit's own data source, which only
holds the cells from the storyboard. Over-counting therefore does not leave a blank row:
UIKit asks for an index past the end of that array and throws
`NSRangeException: index N beyond bounds [0 .. N-1]`, which aborts the process.

That is exactly AltStore-2026-12-01-142433 (Settings tab, iOS 16.7.16, build 103): round 26
added `ForkRow.kernelSandbox` but not a sixth cell to the storyboard, so the fork section
advertised 6 rows over 5 cells.

This script fails the build if the invariant is broken again. It checks every enum-backed
section whose row count is a row enum:

    Section.fork      -> ForkRow.allCases.count
    Section.account   -> AccountRow.allCases.count   (only when the account is shown)
    Section.credits   -> CreditsRow.allCases.count
    Section.techyThings, Section.support, Section.debug likewise

Usage:
    python3 scripts/settings-static-table-audit.py            # check
    python3 scripts/settings-static-table-audit.py --verbose  # print every section
"""

from __future__ import annotations

import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STORYBOARD = ROOT / "AltStore/Settings/Base.lproj/Settings.storyboard"
CONTROLLER = ROOT / "AltStore/Settings/SettingsViewController.swift"

# Section order in `SettingsViewController.Section`, which the comment in that file states must
# mirror the storyboard exactly. Used to map a section enum case to its storyboard block.
SECTION_ORDER = [
    "signIn",
    "account",
    "patreon",
    "display",
    "instructions",
    "techyThings",
    "credits",
    "support",
    "macDirtyCow",
    "fork",
    "debug",
]

# Swift row enum that backs each section, where one exists.
SECTION_ROW_ENUM = {
    "fork": "ForkRow",
    "account": "AccountRow",
    "credits": "CreditsRow",
    "techyThings": "TechyThingsRow",
    "support": "SupportRow",
    "debug": "DebugRow",
}

# Rooms where the controller deliberately returns 0 for a *hidden* section. Those are fine:
# 0 rows can never over-run the storyboard.
DYNAMIC_SECTIONS = {"signIn", "account"}

NS_URI = "{http://www.apple.com/2010/ios/ib}"


def die(message: str) -> None:
    print(f"settings-static-table-audit: FAIL: {message}")
    sys.exit(1)


def storyboard_sections() -> list[dict]:
    """Returns one dict per UITableView section: its cell count and the section id."""
    if not STORYBOARD.exists():
        die(f"{STORYBOARD} not found")
    try:
        tree = ET.parse(STORYBOARD)
    except ET.ParseError as error:  # a broken storyboard is its own build failure
        die(f"{STORYBOARD.name} is not valid XML: {error}")

    sections: list[dict] = []
    for element in tree.iter():
        if not element.tag.endswith("tableViewSection"):
            continue
        cells = [child for child in element.iter() if child.tag.endswith("tableViewCell")]
        sections.append({"id": element.get("id", "?"), "cells": len(cells)})
    return sections


def enum_counts() -> dict[str, int]:
    """Counts `case` entries inside each `enum X: Int, CaseIterable` block."""
    source = CONTROLLER.read_text(encoding="utf-8")
    counts: dict[str, int] = {}
    for name in set(SECTION_ROW_ENUM.values()):
        match = re.search(
            rf"enum\s+{re.escape(name)}\s*:\s*Int\s*,\s*CaseIterable\s*\{{(.*?)^\s*\}}",
            source,
            re.S | re.M,
        )
        if not match:
            die(f"could not find `enum {name}: Int, CaseIterable` in {CONTROLLER.name}")
        body = match.group(1)
        # one `case name` per line; `case a, b` is not used in this file, but count identifiers
        cases = 0
        for line in body.splitlines():
            line = line.split("//")[0].strip()
            if line.startswith("case "):
                cases += len([part for part in line[5:].split(",") if part.strip()])
        counts[name] = cases
    return counts


def main() -> int:
    verbose = "--verbose" in sys.argv[1:]

    sections = storyboard_sections()
    if len(sections) != len(SECTION_ORDER):
        die(
            f"storyboard has {len(sections)} tableViewSections but Section declares "
            f"{len(SECTION_ORDER)} cases; the two must stay in the same order"
        )

    counts = enum_counts()
    problems: list[str] = []

    for index, name in enumerate(SECTION_ORDER):
        cells = sections[index]["cells"]
        enum_name = SECTION_ROW_ENUM.get(name)
        declared = counts.get(enum_name) if enum_name else None

        if verbose:
            declared_text = f"{enum_name}.allCases={declared}" if enum_name else "n/a"
            print(f"  section[{index:2d}] {name:13s} storyboard cells={cells:2d}  {declared_text}")

        if declared is None:
            continue

        # The controller advertises `declared` rows whenever the section is visible, and a
        # dynamic section may advertise 0. Anything above the storyboard cell count is fatal.
        if name in DYNAMIC_SECTIONS:
            # 0 or `declared` are both possible at runtime; only the upper bound matters.
            if declared > cells:
                problems.append(
                    f"section .{name}: {enum_name} declares {declared} rows but the storyboard "
                    f"section has {cells} cells (visible state would abort UIKit)"
                )
            continue

        if declared != cells:
            problems.append(
                f"section .{name}: {enum_name} declares {declared} rows but the storyboard "
                f"section has {cells} cells"
            )

    if problems:
        print("settings-static-table-audit: FAIL")
        for problem in problems:
            print("  ✗ " + problem)
        print()
        print("  Settings is a static table view: numberOfRows must match the storyboard's")
        print("  <tableViewCell> count exactly, or UIKit throws NSRangeException from")
        print("  heightForRowAt and the process aborts (crash 2026-12-01-142433).")
        print("  Fix: add/remove a <tableViewCell> in AltStore/Settings/Base.lproj/Settings.storyboard")
        print("  in the same commit as the enum change.")
        return 1

    print(
        f"settings-static-table-audit: OK, {len(sections)} sections, "
        f"{sum(s['cells'] for s in sections)} static cells, every row enum matches its section"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
