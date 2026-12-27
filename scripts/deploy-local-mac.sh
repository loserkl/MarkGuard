#!/usr/bin/env bash
set -euo pipefail

APP_SRC="src-tauri/target/release/bundle/macos/MarkGuard.app"
APP_DST="/Applications/MarkGuard.app"
LEGACY_DST="/Applications/MavltGuard.app"

osascript -e 'tell application "MarkGuard" to quit' 2>/dev/null || true
osascript -e 'tell application "MavltGuard" to quit' 2>/dev/null || true
sleep 1
OLD_PIDS="$(pgrep -f '/Applications/(MarkGuard|MavltGuard)\.app/Contents/MacOS/(markguard|mavltguard)' || true)"
if [ -n "$OLD_PIDS" ]; then
  kill $OLD_PIDS 2>/dev/null || true
  sleep 1
fi

if [ -d "$LEGACY_DST" ]; then
  rm -rf "$LEGACY_DST"
fi

ditto "$APP_SRC" "$APP_DST"
xattr -cr "$APP_DST"
codesign --force --deep --sign - "$APP_DST"
codesign --verify --deep --strict "$APP_DST"
echo "SIGN_OK"
open "$APP_DST"
sleep 2
pgrep -af '/Applications/MarkGuard.app/Contents/MacOS/markguard' || true
