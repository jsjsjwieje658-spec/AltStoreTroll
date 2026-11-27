#!/usr/bin/env bash
#
# scripts/build-trollstore.sh — build an unsigned, TrollStore-ready .ipa of the fork.
#
# Why the flags below:
#   * The embedded server needs private entitlements (platform-application,
#     com.apple.private.mobileinstall.allowedSPI, …). Apple will not notarise those,
#     so the app is distributed through TrollStore, which signs on-device with
#     ldid and a CoreTrust bypass.
#   * We therefore build with code signing disabled, then embed the entitlements
#     file into the binary with ldid so TrollStore (and the on-device
#     fine-grained signing) keeps them.
#   * Deployment target is 16.0 (see docs/IOS16_COMPAT.md), so one .ipa runs on
#     iOS 16.x through 26.x.
#   * SWIFT_ACTIVE_COMPILATION_CONDITIONS is cleared on purpose: it normally
#     contains MARKETPLACE, and the marketplace code paths hard-fail on iOS < 17.4
#     (`fatalError("MARKETPLACE builds don't support iOS versions prior to 17.4")`).
#     A TrollStore/Classic build must take the non-marketplace paths.
#
# Requires macOS + Xcode 15/16 (xcodebuild) and ldid (`brew install ldid`).
#
# Usage:
#   scripts/build-trollstore.sh                       # build + package
#   TEAM_ID=ABCDE12345 scripts/build-trollstore.sh    # override team id in entitlements
#   SKIP_BUILD=1 scripts/build-trollstore.sh          # only re-package an existing build
#
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

SCHEME="${SCHEME:-AltStore}"
CONFIGURATION="${CONFIGURATION:-Release}"
BUILD_DIR="${BUILD_DIR:-$ROOT_DIR/build}"
APP_PATH="$BUILD_DIR/Build/Products/$CONFIGURATION-iphoneos/AltStore.app"
ENTITLEMENTS="$ROOT_DIR/AltStore/AltStore-TrollStore.entitlements"
OUTPUT_IPA="${OUTPUT_IPA:-$BUILD_DIR/AltStore-fork-trollstore.ipa}"
TEAM_ID="${TEAM_ID:-6XVY5G3U44}"

# Xcode 26's linker rejects the committed archives with "not 8-byte aligned".
bash "$ROOT_DIR/scripts/repack-static-libs.sh"

if [[ "${SKIP_BUILD:-0}" != "1" ]]; then
  echo "==> Building $SCHEME ($CONFIGURATION) for iOS 16.0+ (unsigned)"
  xcodebuild \
    -project AltStore.xcodeproj \
    -scheme "$SCHEME" \
    -configuration "$CONFIGURATION" \
    -destination 'generic/platform=iOS' \
    -derivedDataPath "$BUILD_DIR" \
    CODE_SIGNING_ALLOWED=NO \
    CODE_SIGNING_REQUIRED=NO \
    CODE_SIGN_IDENTITY="" \
    CODE_SIGN_ENTITLEMENTS="$ENTITLEMENTS" \
    IPHONEOS_DEPLOYMENT_TARGET=16.0 \
    SWIFT_ACTIVE_COMPILATION_CONDITIONS= \
    MARKETING_VERSION="${MARKETING_VERSION:-2.3.12-troll}" \
    build
fi

[[ -d "$APP_PATH" ]] || { echo "error: $APP_PATH not found" >&2; exit 1; }

echo "==> Embedding entitlements with ldid"
# Work on a copy of the entitlements so the repo file is never mutated.
TEMP_ENTITLEMENTS="$(mktemp -t altstore-trollstore)".plist
sed "s/6XVY5G3U44/$TEAM_ID/g" "$ENTITLEMENTS" > "$TEMP_ENTITLEMENTS"

if ! command -v ldid >/dev/null 2>&1; then
  echo "error: ldid not found (brew install ldid)" >&2
  exit 1
fi
ldid -S"$TEMP_ENTITLEMENTS" "$APP_PATH/AltStore"
rm -f "$TEMP_ENTITLEMENTS"

echo "==> Verifying the embedded entitlements"
if command -v ldid >/dev/null 2>&1; then
  ldid -e "$APP_PATH/AltStore" | grep -q "platform-application" \
    || { echo "error: platform-application entitlement missing after signing" >&2; exit 1; }
  ldid -e "$APP_PATH/AltStore" | grep -q "com.apple.private.mobileinstall.allowedSPI" \
    || { echo "error: mobileinstall SPI entitlement missing after signing" >&2; exit 1; }
fi

echo "==> Packaging $OUTPUT_IPA"
STAGING="$(mktemp -d)"
mkdir -p "$STAGING/Payload"
cp -R "$APP_PATH" "$STAGING/Payload/"
# Remove signature blobs Xcode may have left behind; TrollStore re-signs anyway.
rm -rf "$STAGING/Payload/AltStore.app/_CodeSignature"
( cd "$STAGING" && zip -qry "$OUTPUT_IPA" Payload )
rm -rf "$STAGING"

echo
echo "Done: $OUTPUT_IPA"
echo "Install: AirDrop / Files → open with TrollStore, or:"
echo "  TrollStore → Apps → + → select $OUTPUT_IPA"
echo
echo "After launching AltStore: Settings should show \"Embedded server: Running\"."
echo "If it shows a diagnosis instead, open Settings → Diagnosis for the root cause."
