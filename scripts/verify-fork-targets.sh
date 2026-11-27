#!/usr/bin/env bash
#
# scripts/verify-fork-targets.sh — guard against "code on disk but never compiled".
#
# Every Swift file under the fork directories must belong to the AltStore target's
# Sources build phase. A file that is not in the build phase is dead code: the
# compiler never sees it, no error is raised, and the feature silently does not
# exist in the shipped app. This script makes that failure loud.
#
# Checks
#   1. each fork file appears in project.pbxproj as PBXFileReference + PBXBuildFile
#      + an entry of the Sources phase
#   2. no duplicated object ids
#   3. scripts/ios16-audit.py finds no unguarded iOS 17-only API
#   4. no orphan references to the deleted ErrorLog* view controllers
#   5. every fork/patched source still parses (swiftc -parse; no iOS SDK needed)
#
# Usage: scripts/verify-fork-targets.sh
#
set -uo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

PROJECT="AltStore.xcodeproj/project.pbxproj"
FAILURES=0

fail() { echo "  ✗ $1"; FAILURES=$((FAILURES + 1)); }
ok() { echo "  ✓ $1"; }

echo "==> 1/4 Fork sources are members of the AltStore target"
if [[ ! -f "$PROJECT" ]]; then
  echo "error: $PROJECT not found" >&2
  exit 2
fi

while IFS= read -r file; do
  name="$(basename "$file")"

  if ! grep -q "/\* $name \*/ = {isa = PBXFileReference" "$PROJECT"; then
    fail "$file: no PBXFileReference"
    continue
  fi

  if ! grep -q "/\* $name in Sources \*/ = {isa = PBXBuildFile" "$PROJECT"; then
    fail "$file: no PBXBuildFile (never compiled)"
    continue
  fi

  build_id="$(grep -o "[A-F0-9]\{24\} /\* $name in Sources \*/ = {isa = PBXBuildFile" "$PROJECT" | head -1 | cut -d' ' -f1)"
  if [[ -z "$build_id" ]] || ! grep -q "^\s*$build_id /\* $name in Sources \*/,$" "$PROJECT"; then
    fail "$file: not in any Sources build phase"
    continue
  fi

  ok "$file"
done < <(find AltStore/ForkKit AltStore/EmbeddedServer AltStore/Diagnostics -name '*.swift' | sort)

echo "==> 2/4 No duplicated object ids"
duplicates="$(grep -oE "^\s+[A-F0-9]{24} /\*.*\*/ = \{" "$PROJECT" | awk '{print $1}' | sort | uniq -d)"
if [[ -n "$duplicates" ]]; then
  while IFS= read -r id; do fail "duplicate object id: $id"; done <<< "$duplicates"
else
  ok "object ids are unique"
fi

if python3 scripts/pbxproj-lint.py > /tmp/pbxproj-lint.log 2>&1; then
  ok "$(tail -1 /tmp/pbxproj-lint.log)"
else
  fail "project.pbxproj is not a valid old-style plist:"
  sed 's/^/      /' /tmp/pbxproj-lint.log
fi

echo "==> 3/4 iOS 16 API audit"
if python3 scripts/ios16-audit.py --root AltStore > /tmp/ios16-audit.log 2>&1; then
  ok "$(tail -1 /tmp/ios16-audit.log)"
else
  fail "ios16-audit.py reported blockers:"
  sed 's/^/      /' /tmp/ios16-audit.log
fi

echo "==> 4/4 Replaced view controllers are gone (ErrorLogTableViewCell stays: reused)"
for type in ErrorLogViewController ErrorDetailsViewController; do
  # Ignore comments: the new screens document what they replaced.
  if grep -rn "\b$type\b" --include='*.swift' AltStore/ AltStoreCore/ 2>/dev/null \
       | grep -v ':[0-9]*:[[:space:]]*//' | grep -q .; then
    fail "$type is still referenced but its file was replaced by the Diagnosis screens"
  else
    ok "$type fully replaced"
  fi
done

if grep -rq "class ErrorDetailsViewController\|class ErrorLogViewController" --include='*.swift' AltStore/ 2>/dev/null; then
  fail "an old ErrorLog/ErrorDetails class definition still exists"
else
  ok "no duplicate screen implementations"
fi

echo "==> 5/5 Swift syntax parse (catches unbalanced braces from manual patching)"
if command -v swiftc >/dev/null 2>&1 || [[ -x /home/user/.local/swift/usr/bin/swiftc ]]; then
  SWIFTC="${SWIFTC:-$(command -v swiftc || echo /home/user/.local/swift/usr/bin/swiftc)}"
  parse_failures=0
  while IFS= read -r file; do
    # -parse only checks the grammar; it does not need the iOS SDK.
    if ! "$SWIFTC" -parse "$file" >/dev/null 2>&1; then
      fail "$file: syntax error (-parse failed)"
      parse_failures=$((parse_failures + 1))
    fi
  done < <(find AltStore/ForkKit AltStore/EmbeddedServer AltStore/Diagnostics AltStore/Components/AltContentUnavailableView.swift \
             "AltStore/Managing Apps/AppManager.swift" "AltStore/Managing Apps/AppTracker.swift" \
             AltStore/Server/Server.swift AltStore/Server/ServerManager.swift \
             AltStore/Operations/FindServerOperation.swift AltStore/Operations/SendAppOperation.swift \
             AltStore/AppDelegate.swift AltStore/SceneDelegate.swift \
             AltStore/Settings/SettingsViewController.swift -name '*.swift' 2>/dev/null | sort)
  [[ "$parse_failures" -eq 0 ]] && ok "all patched/fork sources parse cleanly"
else
  echo "  - skipped (swiftc not found)"
fi

echo
if [[ "$FAILURES" -gt 0 ]]; then
  echo "FAILED: $FAILURES problem(s). A fork file is probably not compiled into the app."
  exit 1
fi

echo "OK: all fork sources are compiled by the AltStore target."
