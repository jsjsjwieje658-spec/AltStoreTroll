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
#   6. AltSign is pinned to a branch whose SRP code is *not* disabled by MARKETPLACE,
#      and the iOS libcorecrypto linker stub exists and is linked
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
done < <(find AltStore/ForkKit AltStore/EmbeddedServer AltStore/Diagnostics AltStore/JIT -name '*.swift' | sort)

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
             AltStore/main.swift AltStore/AppDelegate.swift AltStore/SceneDelegate.swift \
             AltStore/Settings/SettingsViewController.swift -name '*.swift' 2>/dev/null | sort)
  [[ "$parse_failures" -eq 0 ]] && ok "all patched/fork sources parse cleanly"
else
  echo "  - skipped (swiftc not found)"
fi

echo "==> 6/6 AltSign SRP is real (no MARKETPLACE) and links (libcorecrypto stub)"

# AltSign's `marketplace` branch compiles its SRP out: GSAContext.makeAKey()/makeX()/…
# return nil under `#if MARKETPLACE`, so sign-in fails with 3020 before any request is
# sent. The fork must never pin that branch again.
EXPECTED_ALTSIGN_PIN="d882f6b00d8fd434429e0df2074026109d25a687"
actual_pin="$(git ls-files -s Dependencies/AltSign 2>/dev/null | awk '{print $2}')"
if [[ "$actual_pin" != "$EXPECTED_ALTSIGN_PIN" ]]; then
  fail "Dependencies/AltSign gitlink is $actual_pin, expected $EXPECTED_ALTSIGN_PIN (AltSign origin/ios14)"
else
  ok "AltSign pinned to ios14 ($actual_pin)"
fi

if [[ -f Dependencies/AltSign/Package.swift ]]; then
  if grep -q 'MARKETPLACE' Dependencies/AltSign/Package.swift; then
    fail "Dependencies/AltSign/Package.swift defines MARKETPLACE — AltSign's SRP would be stubbed to nil and sign-in would fail with 3020"
  else
    ok "AltSign/Package.swift does not define MARKETPLACE"
  fi

  if grep -rn '#if MARKETPLACE' --include='*.swift' Dependencies/AltSign/AltSign 2>/dev/null | grep -q .; then
    fail "Dependencies/AltSign sources contain '#if MARKETPLACE' branches (SRP compiled out)"
  else
    ok "AltSign sources have no '#if MARKETPLACE' branch"
  fi
else
  echo "  - skipped AltSign source checks (submodule not checked out)"
fi

STUB="Dependencies/libcorecrypto-ios.tbd"
if [[ ! -f "$STUB" ]]; then
  fail "$STUB missing (run scripts/gen-corecrypto-tbd.py)"
elif ! grep -q "'/usr/lib/system/libcorecrypto.dylib'" "$STUB"; then
  fail "$STUB does not point at /usr/lib/system/libcorecrypto.dylib"
elif ! grep -q '$(SRCROOT)/Dependencies/libcorecrypto-ios.tbd' "$PROJECT"; then
  fail "$STUB exists but the AltStore target does not link it (OTHER_LDFLAGS)"
elif python3 scripts/gen-corecrypto-tbd.py --check > /tmp/corecrypto-tbd.log 2>&1; then
  ok "$(tail -1 /tmp/corecrypto-tbd.log | sed 's/^✓ //')"
else
  fail "$STUB is stale or cannot be verified:"
  sed 's/^/      /' /tmp/corecrypto-tbd.log
fi

echo
if [[ "$FAILURES" -gt 0 ]]; then
  echo "FAILED: $FAILURES problem(s). A fork file is probably not compiled into the app."
  exit 1
fi

echo "OK: all fork sources are compiled by the AltStore target."
