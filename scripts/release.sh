#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

VERSION="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' SnatchApp/Info.plist)"
BUILD_DIR="$ROOT_DIR/build/release"
ARCHIVE_PATH="$BUILD_DIR/Snatch.xcarchive"
UPLOAD_DIR="$BUILD_DIR/upload"
EXPORT_DIR="$BUILD_DIR/notarized"
DIST_DIR="$BUILD_DIR/dist"
ZIP_NAME="Snatch-${VERSION}-universal.zip"
ZIP_PATH="$DIST_DIR/$ZIP_NAME"

echo "==> Preparing release for Snatch v${VERSION} (universal arm64 + x86_64)"
rm -rf "$BUILD_DIR"
mkdir -p "$BUILD_DIR" "$DIST_DIR"

echo "==> Building embedded wireguard-go static library (universal arm64 + x86_64)"
./scripts/build-wireguard-go.sh

echo "==> Generating Xcode project & running unit tests"
xcodegen generate
xcodebuild -project Snatch.xcodeproj -scheme SnatchCoreTests -derivedDataPath build/DerivedData test

echo "==> Archiving Release universal build"
xcodebuild \
  -project Snatch.xcodeproj \
  -scheme Snatch \
  -configuration Release \
  -derivedDataPath build/DerivedData \
  -archivePath "$ARCHIVE_PATH" \
  -allowProvisioningUpdates \
  ARCHS="arm64 x86_64" \
  ONLY_ACTIVE_ARCH=NO \
  archive

echo "==> Uploading archive to Apple Notary Service (Developer ID cloud signing)"
xcodebuild \
  -exportArchive \
  -archivePath "$ARCHIVE_PATH" \
  -exportOptionsPlist packaging/ExportOptions-notarize.plist \
  -exportPath "$UPLOAD_DIR" \
  -allowProvisioningUpdates

echo "==> Waiting for Apple notarization ticket..."
MAX_ATTEMPTS=60
SLEEP_SEC=10
EXPORTED=0
for i in $(seq 1 "$MAX_ATTEMPTS"); do
  if xcodebuild -exportNotarizedApp -archivePath "$ARCHIVE_PATH" -exportPath "$EXPORT_DIR" 2>&1; then
    EXPORTED=1
    break
  fi
  echo "    Notarization still in progress (${i}/${MAX_ATTEMPTS})... waiting ${SLEEP_SEC}s"
  sleep "$SLEEP_SEC"
done

if [ "$EXPORTED" -ne 1 ]; then
  echo "ERROR: Timed out waiting for Apple notarization." >&2
  exit 1
fi

APP_PATH="$EXPORT_DIR/Snatch Dev.app"
echo "==> Verifying codesign, stapler, and Gatekeeper assessment"
lipo -info "$APP_PATH/Contents/MacOS/Snatch Dev" "$APP_PATH/Contents/Library/SystemExtensions/com.grikomsn.snatch.network.systemextension/Contents/MacOS/com.grikomsn.snatch.network"
codesign --verify --deep --strict --verbose=2 "$APP_PATH"
xcrun stapler validate "$APP_PATH"
spctl -a -vvv -t exec "$APP_PATH"

echo "==> Packaging $ZIP_NAME"
ditto -c -k --sequesterRsrc --keepParent "$APP_PATH" "$ZIP_PATH"
(cd "$DIST_DIR" && shasum -a 256 "$ZIP_NAME" > "${ZIP_NAME}.sha256")

echo "==> Release artifacts ready:"
ls -lh "$DIST_DIR"
cat "${ZIP_PATH}.sha256"
