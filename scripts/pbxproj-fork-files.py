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
    python3 scripts/pbxproj-fork-files.py --remove AltStore/Settings/Error Log/ErrorLogViewController.swift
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
    "AltStore/Components/AltContentUnavailableView.swift",
    "AltStore/EmbeddedServer/EmbeddedServer.swift",
    "AltStore/EmbeddedServer/LoopbackConnection.swift",
    "AltStore/EmbeddedServer/EmbeddedServerRequestHandler.swift",
    "AltStore/EmbeddedServer/LocalAppInstaller.swift",
    "AltStore/EmbeddedServer/LocalAnisetteProvider.swift",
    "AltStore/Diagnostics/DiagnosisRecorder.swift",
    "AltStore/Diagnostics/EntitlementReader.swift",
    "AltStore/Diagnostics/AppReadinessEnvironment.swift",
    "AltStore/Diagnostics/SelfTestRunner.swift",
    "AltStore/Diagnostics/DiagnosisLogViewController.swift",
    "AltStore/Diagnostics/DiagnosisReportViewController.swift",
    "AltStore/Diagnostics/EmbeddedServerStatusViewController.swift",
    "AltStore/Diagnostics/SettingsReadinessHeaderView.swift",
    "AltStore/ForkKit/Diagnostics/DiagnosisModels.swift",
    "AltStore/ForkKit/Diagnostics/DiagnosisRules.swift",
    "AltStore/ForkKit/Diagnostics/DiagnosisEngine.swift",
    "AltStore/ForkKit/Diagnostics/DiagnosisRedactor.swift",
    "AltStore/ForkKit/Diagnostics/DiagnosisLogStore.swift",
    "AltStore/ForkKit/Diagnostics/DiagnosisStageInference.swift",
    "AltStore/ForkKit/Readiness/ReadinessModels.swift",
    "AltStore/ForkKit/Readiness/ReadinessEnvironment.swift",
    "AltStore/ForkKit/Readiness/ReadinessEngine.swift",
    "AltStore/ForkKit/Support/SelfInstallStager.swift",
    "AltStore/ForkKit/Support/AltStoreBundleIdentifier.swift",
    "AltStore/ForkKit/Transport/LoopbackChannel.swift",
]


def object_id(seed: str) -> str:
    """Stable 24-hex-character Xcode object id derived from the path."""
    digest = hashlib.sha1(("altstore-fork:" + seed).encode("utf-8")).hexdigest()
    return ("F0" + digest.upper())[:24]


def file_ref_id(path: str) -> str:
    return object_id("fileref:" + path)


def build_file_id(path: str) -> str:
    return object_id("buildfile:" + path)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--verify", action="store_true")
    parser.add_argument("--remove", action="append", default=[])
    args = parser.parse_args()

    with open(PROJECT, encoding="utf-8") as handle:
        content = handle.read()

    problems: list[str] = []

    # ---------------------------------------------------------------- removal
    if args.remove:
        for path in args.remove:
            name = path.rsplit("/", 1)[-1]
            content = re.sub(r"^\t\t[A-F0-9]{24} /\* " + re.escape(name) + r" in Sources \*/ = \{.*?\};\n",
                             "", content, flags=re.MULTILINE | re.DOTALL)
            content = re.sub(r"^\t\t[A-F0-9]{24} /\* " + re.escape(name) + r" \*/ = \{isa = PBXFileReference;.*?\};\n",
                             "", content, flags=re.MULTILINE | re.DOTALL)
            content = re.sub(r"^\t\t\t\t[A-F0-9]{24} /\* " + re.escape(name) + r" in Sources \*/,\n",
                             "", content, flags=re.MULTILINE)

    # ---------------------------------------------------------------- addition
    missing_build_files = []
    for path in SOURCES:
        name = path.rsplit("/", 1)[-1]
        ref = file_ref_id(path)
        build = build_file_id(path)

        if f"{ref} /* {name} */ = {{isa = PBXFileReference" not in content:
            file_reference = (
                f"\t\t{ref} /* {name} */ = {{isa = PBXFileReference; lastKnownFileType = sourcecode.swift; "
                f"name = {name}; path = {path}; sourceTree = SOURCE_ROOT; }};\n"
            )
            content = content.replace("/* End PBXFileReference section */",
                                      file_reference + "/* End PBXFileReference section */", 1)

        if f"{build} /* {name} in Sources */ = {{isa = PBXBuildFile" not in content:
            build_reference = (
                f"\t\t{build} /* {name} in Sources */ = {{isa = PBXBuildFile; fileRef = {ref} /* {name} */; }};\n"
            )
            content = content.replace("/* End PBXBuildFile section */",
                                      build_reference + "/* End PBXBuildFile section */", 1)

        # Group membership (navigator only; not required for compilation but keeps
        # the project readable and lets a human diff the file list).
        if f"{ref} /* {name} */," not in content:
            group_anchor = f"/* Begin PBXGroup section */"
            if f"{object_id('group:' + GROUP_NAME)} /* {GROUP_NAME} */ = {{" not in content:
                group = (
                    f"\t\t{object_id('group:' + GROUP_NAME)} /* {GROUP_NAME} */ = {{\n"
                    f"\t\t\tisa = PBXGroup;\n"
                    f"\t\t\tchildren = (\n"
                    f"\t\t\t);\n"
                    f"\t\t\tname = {GROUP_NAME};\n"
                    f"\t\t\tsourceTree = \"<group>\";\n"
                    f"\t\t}};\n"
                )
                content = content.replace(group_anchor, group_anchor + "\n" + group, 1)

            content = content.replace(
                f"\t\t\tchildren = (\n\t\t\t);\n\t\t\tname = {GROUP_NAME};",
                f"\t\t\tchildren = (\n\t\t\t\t{ref} /* {name} */,\n\t\t\t);\n\t\t\tname = {GROUP_NAME};",
                1,
            )

        # Sources build phase of the AltStore target.
        if f"{build} /* {name} in Sources */," not in content:
            missing_build_files.append((build, name))

    if missing_build_files:
        # Locate the Sources phase that belongs to the AltStore target.
        target_match = re.search(
            rf"/\* {TARGET_NAME} \*/ = {{\n\t\t\tisa = PBXNativeTarget;.*?buildPhases = \((.*?)\);",
            content, flags=re.DOTALL,
        )
        if not target_match:
            print(f"error: could not locate the {TARGET_NAME} target", file=sys.stderr)
            return 2

        phase_ids = re.findall(r"([A-F0-9]{24}) /\* Sources \*/", target_match.group(1))
        if not phase_ids:
            print("error: could not locate the Sources build phase", file=sys.stderr)
            return 2

        phase_id = phase_ids[0]
        phase_match = re.search(
            rf"{phase_id} /\* Sources \*/ = {{\n\t\t\tisa = PBXSourcesBuildPhase;\n\t\t\tbuildActionMask = \d+;\n\t\t\tfiles = \(\n(.*?)\t\t\t\);",
            content, flags=re.DOTALL,
        )
        if not phase_match:
            print("error: could not parse the Sources phase body", file=sys.stderr)
            return 2

        additions = "".join(f"\t\t\t\t{build} /* {name} in Sources */,\n" for build, name in missing_build_files)
        content = content[:phase_match.start(1)] + additions + content[phase_match.start(1):]

    if not args.verify:
        with open(PROJECT, "w", encoding="utf-8") as handle:
            handle.write(content)

    # ---------------------------------------------------------------- verify
    for path in SOURCES:
        name = path.rsplit("/", 1)[-1]
        build = build_file_id(path)

        if f"{build} /* {name} in Sources */," not in content:
            problems.append(f"{path}: not in the {TARGET_NAME} Sources build phase")

        if f"{build} /* {name} in Sources */ = {{isa = PBXBuildFile" not in content:
            problems.append(f"{path}: missing PBXBuildFile entry")

        if f"{file_ref_id(path)} /* {name} */ = {{isa = PBXFileReference" not in content:
            problems.append(f"{path}: missing PBXFileReference entry")

    # Balanced braces / parentheses sanity check.
    if content.count("{") != content.count("}"):
        problems.append("project.pbxproj: unbalanced braces after patching")
    if content.count("(") != content.count(")"):
        problems.append("project.pbxproj: unbalanced parentheses after patching")

    # Deployment target must be 16.0 for the iOS 16 fork profile.
    if "IPHONEOS_DEPLOYMENT_TARGET = 16.0;" not in content:
        problems.append("project.pbxproj: IPHONEOS_DEPLOYMENT_TARGET is not 16.0")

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
