#!/usr/bin/env bash
#
# scripts/repack-static-libs.sh — fix "not 8-byte aligned" linker errors.
#
# `Dependencies/libcurl/libcurl.a` (and `libfragmentzip.a`) are prebuilt archives
# committed by upstream years ago with an old `ar`. Xcode 26's new linker refuses
# them:
#
#   ld: 64-bit mach-o member 'libcurl_la-gskit.o' not 8-byte aligned in
#       'Dependencies/libcurl/libcurl.a'
#
# `libtool -static` re-creates the archive with correct member alignment, which is
# the standard fix for this error. The archives are only repacked in the build
# tree, never committed back.
#
# Requires macOS (libtool). Run it before xcodebuild on a device build.
#
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

LIBRARIES=(
  "Dependencies/libcurl/libcurl.a"
  "Dependencies/fragmentzip/libfragmentzip.a"
)

if ! command -v libtool >/dev/null 2>&1; then
  echo "warning: libtool not found, skipping archive repack (needed on macOS only)" >&2
  exit 0
fi

for library in "${LIBRARIES[@]}"; do
  if [[ ! -f "$library" ]]; then
    echo "warning: $library missing, skipping" >&2
    continue
  fi

  workdir="$(mktemp -d)"
  if ! (cd "$workdir" && ar x "$ROOT_DIR/$library" 2>/dev/null); then
    echo "warning: could not extract $library, skipping" >&2
    rm -rf "$workdir"
    continue
  fi

  if ! libtool -static -o "$workdir/repacked.a" "$workdir"/*.o 2>/dev/null; then
    echo "warning: could not repack $library, keeping the original" >&2
    rm -rf "$workdir"
    continue
  fi

  cp "$workdir/repacked.a" "$library"
  rm -rf "$workdir"
  echo "repacked $library"
done
