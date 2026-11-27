#!/usr/bin/env bash
#
# scripts/repack-static-libs.sh — fix "not 8-byte aligned" linker errors.
#
# `Dependencies/libcurl/libcurl.a` (a fat archive with 5 slices) and
# `Dependencies/fragmentzip/libfragmentzip.a` are prebuilt archives committed by
# upstream years ago with an old `ar`. Xcode 26's new linker refuses them:
#
#   ld: 64-bit mach-o member 'libcurl_la-gskit.o' not 8-byte aligned in
#       'Dependencies/libcurl/libcurl.a'
#
# ...and llvm-ar refuses to even read them (`ar x` fails), so the usual
# "ar x + libtool -static" repair does not work. scripts/ar_extract.py parses the
# archive (including fat slices) directly, then:
#   * one `libtool -static` per slice, so the symbol table is regenerated with
#     correct member alignment, and
#   * `lipo -create` to merge the slices back into one fat archive.
#
# The archives are only repacked in the build tree; nothing is committed back.
# Requires macOS (libtool, lipo). Safe to run multiple times.
#
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

LIBRARIES=(
  "Dependencies/libcurl/libcurl.a"
  "Dependencies/fragmentzip/libfragmentzip.a"
)

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "warning: not macOS, skipping archive repack (only macOS builds need it)" >&2
  exit 0
fi

for library in "${LIBRARIES[@]}"; do
  if [[ ! -f "$library" ]]; then
    echo "warning: $library missing, skipping" >&2
    continue
  fi

  workdir="$(mktemp -d)"
  objects="$workdir/objects"
  mkdir -p "$objects"

  if ! python3 scripts/ar_extract.py "$library" "$objects" >/dev/null; then
    echo "warning: could not extract $library, keeping the original" >&2
    rm -rf "$workdir"
    continue
  fi

  archives=()
  for slice in "$objects"/slice_*; do
    [[ -d "$slice" ]] || continue
    slice_archive="$workdir/$(basename "$slice").a"
    # shellcheck disable=SC2046
    libtool -static -o "$slice_archive" $(find "$slice" -name '*.o' | sort) 2>/dev/null
    archives+=("$slice_archive")
  done

  if [[ ${#archives[@]} -gt 0 ]]; then
    lipo -create -output "$workdir/repacked.a" "${archives[@]}"
  else
    # shellcheck disable=SC2046
    libtool -static -o "$workdir/repacked.a" $(find "$objects" -maxdepth 1 -name '*.o' | sort) 2>/dev/null
  fi

  cp "$workdir/repacked.a" "$library"
  rm -rf "$workdir"
  echo "repacked $library"
done
