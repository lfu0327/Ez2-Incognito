#!/bin/zsh
set -euo pipefail
cd "$(dirname "$0")"

APP_NAME="Ez2 無痕查看.app"
OUT_DIR="$(pwd)/dist"
APP_DIR="$OUT_DIR/$APP_NAME"
rm -rf "$APP_DIR"
mkdir -p "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/Resources"

echo "[1/4] Building Rust staticlibs (arm64 + x86_64)..."
cargo build --release --target aarch64-apple-darwin
cargo build --release --target x86_64-apple-darwin

echo "[2/4] Linking Universal Binary macOS .app..."
clang -arch arm64 -O2 -fobjc-arc -mmacosx-version-min=11.0 \
  shim/main.m target/aarch64-apple-darwin/release/libez2_incognito.a \
  -framework Cocoa -framework ApplicationServices -framework WebKit \
  -o /tmp/Ez2Incognito_arm64
clang -arch x86_64 -O2 -fobjc-arc -mmacosx-version-min=11.0 \
  shim/main.m target/x86_64-apple-darwin/release/libez2_incognito.a \
  -framework Cocoa -framework ApplicationServices -framework WebKit \
  -o /tmp/Ez2Incognito_x86_64
lipo -create -output "$APP_DIR/Contents/MacOS/Ez2Incognito" /tmp/Ez2Incognito_arm64 /tmp/Ez2Incognito_x86_64
rm -f /tmp/Ez2Incognito_arm64 /tmp/Ez2Incognito_x86_64
cp shim/wizard.html "$APP_DIR/Contents/Resources/wizard.html"
if [[ -f "shim/Ez2LocalSign.cer" ]]; then
  cp shim/Ez2LocalSign.cer "$APP_DIR/Contents/Resources/Ez2LocalSign.cer"
fi

echo "[3/4] Writing Info.plist..."
cat > "$APP_DIR/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>zh_TW</string>
  <key>CFBundleExecutable</key>
  <string>Ez2Incognito</string>
  <key>CFBundleIdentifier</key>
  <string>app.ez2.incognito-search</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>Ez2 無痕查看</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>2.9.32</string>
  <key>CFBundleVersion</key>
  <string>67</string>
  <key>LSMinimumSystemVersion</key>
  <string>11.0</string>
  <key>LSUIElement</key>
  <true/>
  <key>NSAppleEventsUsageDescription</key>
  <string>Ez2 無痕查看需要控制 Google Chrome 與 System Events，以在開啟無痕首頁 2 秒後自動輸入關鍵字並按 Enter 搜尋。</string>
  <key>NSScreenCaptureUsageDescription</key>
  <string>Ez2 無痕查看需要螢幕錄製權限，才能於自動搜尋確認排名後錄製 Chrome 無痕視窗並存成 MP4。</string>
  <key>CFBundleURLTypes</key>
  <array>
    <dict>
      <key>CFBundleURLName</key>
      <string>Ez2Incognito</string>
      <key>CFBundleURLSchemes</key>
      <array>
        <string>ez2incognito</string>
      </array>
    </dict>
  </array>
</dict>
</plist>
PLIST

if [[ -f "shim/AppIcon.icns" ]]; then
  cp "shim/AppIcon.icns" "$APP_DIR/Contents/Resources/AppIcon.icns"
  /usr/libexec/PlistBuddy -c "Add :CFBundleIconFile string AppIcon" "$APP_DIR/Contents/Info.plist"
fi

echo "[4/4] Signing and packaging zip..."
SIGN_ID=$(security find-identity -v -p codesigning 2>/dev/null | awk -F'"' '/Developer ID Application/{print $2; exit}')
if [[ -z "$SIGN_ID" ]]; then
  SIGN_ID=$(security find-identity -p codesigning 2>/dev/null | awk -F'"' '/Ez2LocalSign/{print $2; exit}')
fi
if [[ -n "$SIGN_ID" ]]; then
  echo "Using persistent code signing identity: $SIGN_ID"
  codesign --force --deep --sign "$SIGN_ID" "$APP_DIR"
else
  echo "Note: No Developer ID / Ez2LocalSign found; using ad-hoc signature (-)."
  codesign --force --deep --sign - "$APP_DIR"
fi
ditto -c -k --keepParent "$APP_DIR" "$OUT_DIR/Ez2Incognito-macOS.zip"
echo "Done: $APP_DIR"
echo "Zip:  $OUT_DIR/Ez2Incognito-macOS.zip"
