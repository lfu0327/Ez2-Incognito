#!/bin/zsh
set -euo pipefail
cd "$(dirname "$0")"

APP_NAME="Ez2 無痕查看.app"

# v2.9.36 L16/S4: version and build number come only from Cargo.toml.
APP_VER=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -1)
APP_BUILD=$(sed -n '/^\[package.metadata.ez2\]/,/^\[/s/^build = "\(.*\)"$/\1/p' Cargo.toml | head -1)
if [[ -z "$APP_VER" || -z "$APP_BUILD" ]]; then
  echo "ERROR: Cargo.toml 讀不到 version 或 [package.metadata.ez2] build，已停止。" >&2
  exit 1
fi
if ! grep -q "v$APP_VER" shim/wizard.html; then
  echo "ERROR: shim/wizard.html 的版本字樣不是 v$APP_VER（Cargo.toml），請一起更新後再編譯。" >&2
  exit 1
fi
echo "Version $APP_VER (build $APP_BUILD)"
OUT_DIR="$(pwd)/dist"
FINAL_APP_DIR="$OUT_DIR/$APP_NAME"

# v2.9.35 M16: find the signing identity BEFORE touching anything, and build into a
# staging folder; the previous dist app is only replaced after a successful sign.
SIGN_ID=$(security find-identity -v -p codesigning 2>/dev/null | awk -F'"' '/Developer ID Application/{print $2; exit}')
if [[ -z "$SIGN_ID" ]]; then
  SIGN_ID=$(security find-identity -p codesigning 2>/dev/null | awk -F'"' '/Ez2LocalSign/{print $2; exit}')
fi
if [[ -z "$SIGN_ID" ]]; then
  # v2.9.34: 不再退回 ad-hoc 簽章（-）。ad-hoc 每次重編簽章都會變，macOS 會把「輔助使用／螢幕錄製」權限當成新 App 而失效。
  echo "ERROR: 找不到 Developer ID Application 或 Ez2LocalSign 簽章憑證，已停止（不會用 ad-hoc 簽章，dist 裡原本的 App 沒有動）。" >&2
  echo "請先在「鑰匙圈存取」確認 Ez2LocalSign 憑證存在且可用於程式碼簽署，再重跑 ./build-app.sh。" >&2
  exit 1
fi

mkdir -p "$OUT_DIR"
STAGE_DIR="$(mktemp -d "$OUT_DIR/.staging.XXXXXX")"
trap 'rm -rf "$STAGE_DIR"' EXIT
APP_DIR="$STAGE_DIR/$APP_NAME"
mkdir -p "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/Resources"

# v2.9.36 S3: run the tests first; a failing test stops the build (dist untouched).
if [[ "${EZ2_SKIP_TESTS:-0}" != "1" ]]; then
  echo "[0/4] Running tests (set EZ2_SKIP_TESTS=1 to skip)..."
  cargo test -q -- --test-threads=1
  if command -v node >/dev/null 2>&1; then
    for t in tests/*.mjs; do node "$t"; done
  else
    echo "  (node not found: wizard JS tests skipped)"
  fi
fi

echo "[1/4] Building Rust staticlibs (arm64 + x86_64)..."
cargo build --release --target aarch64-apple-darwin
cargo build --release --target x86_64-apple-darwin

echo "[2/4] Linking Universal Binary macOS .app..."
clang -arch arm64 -O2 -fobjc-arc -mmacosx-version-min=11.0 \
  shim/main.m target/aarch64-apple-darwin/release/libez2_incognito.a \
  -framework Cocoa -framework ApplicationServices -framework WebKit \
  -o "$STAGE_DIR/Ez2Incognito_arm64"
clang -arch x86_64 -O2 -fobjc-arc -mmacosx-version-min=11.0 \
  shim/main.m target/x86_64-apple-darwin/release/libez2_incognito.a \
  -framework Cocoa -framework ApplicationServices -framework WebKit \
  -o "$STAGE_DIR/Ez2Incognito_x86_64"
lipo -create -output "$APP_DIR/Contents/MacOS/Ez2Incognito" "$STAGE_DIR/Ez2Incognito_arm64" "$STAGE_DIR/Ez2Incognito_x86_64"
rm -f "$STAGE_DIR/Ez2Incognito_arm64" "$STAGE_DIR/Ez2Incognito_x86_64"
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
  <string>__APP_VER__</string>
  <key>CFBundleVersion</key>
  <string>__APP_BUILD__</string>
  <key>LSMinimumSystemVersion</key>
  <string>11.0</string>
  <key>LSUIElement</key>
  <true/>
  <key>NSAppleEventsUsageDescription</key>
  <string>Ez2 無痕查看會開啟 Google Chrome 無痕視窗進行搜尋。</string>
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
/usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString $APP_VER" "$APP_DIR/Contents/Info.plist"
/usr/libexec/PlistBuddy -c "Set :CFBundleVersion $APP_BUILD" "$APP_DIR/Contents/Info.plist"

if [[ -f "shim/AppIcon.icns" ]]; then
  cp "shim/AppIcon.icns" "$APP_DIR/Contents/Resources/AppIcon.icns"
  /usr/libexec/PlistBuddy -c "Add :CFBundleIconFile string AppIcon" "$APP_DIR/Contents/Info.plist"
fi

echo "[4/4] Signing and packaging zip..."
echo "Using persistent code signing identity: $SIGN_ID"
codesign --force --sign "$SIGN_ID" "$APP_DIR"
codesign --verify --deep --strict "$APP_DIR"
rm -rf "$FINAL_APP_DIR"
mv "$APP_DIR" "$FINAL_APP_DIR"
ditto -c -k --keepParent "$FINAL_APP_DIR" "$OUT_DIR/Ez2Incognito-macOS.zip"
echo "Done: $FINAL_APP_DIR"
echo "Zip:  $OUT_DIR/Ez2Incognito-macOS.zip"
