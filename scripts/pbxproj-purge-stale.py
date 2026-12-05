#!/usr/bin/env python3
"""Remove stale project.pbxproj references for deleted fork files that the
pbxproj-fork-files.py patcher does not own (custom groups it did not create).

Strategy per stale file:
  1. find PBXBuildFile / PBXFileReference object ids whose line mentions the basename,
  2. delete every line in the whole project that contains the basename OR one of the
     collected object ids (covers: build-file dict, file-ref dict, PBXGroup children,
     PBXSourcesBuildPhase files, comment-backreferences),
  3. re-lint.
"""
import re
import sys
from pathlib import Path

PBX = Path("AltStore.xcodeproj/project.pbxproj")
stale_basenames = sys.argv[1:] if len(sys.argv) > 1 else [
    "JITSupport.swift", "krw.c", "socket.h", "utils.h",
]

content = PBX.read_text()
lines = content.splitlines(keepends=True)

ids = set()
for line in lines:
    for base in stale_basenames:
        if base in line:
            # collect the 24-hex object ids on this line (both build-file and file-ref)
            for m in re.finditer(r"\b[0-9A-F]{24}\b", line):
                ids.add(m.group(0))

print(f"object ids to purge: {len(ids)}")
purged_lines = []
removed = 0
for line in lines:
    hit = any(base in line for base in stale_basenames) or any(oid in line for oid in ids)
    if hit:
        removed += 1
        continue
    purged_lines.append(line)

# A purged PBXBuildFile also leaves the sources-phase `fileRef` comment — already
# covered by the id match. Sanity: no dangling references to the ids remain.
remaining = [l for l in purged_lines if any(oid in l for oid in ids)]
print(f"removed {removed} lines; dangling id refs left: {len(remaining)}")
for l in remaining[:5]:
    print("  DANGLING:", l.strip()[:120])

if removed:
    PBX.write_text("".join(purged_lines))
    print("written")
else:
    print("nothing to remove")
