#!/usr/bin/env bash
set -euo pipefail

APP_SRC="src-tauri/target/release/bundle/macos/MavltGuard.app"
APP_DST="/Applications/MavltGuard.app"

npm run tauri:build

osascript -e 'tell application "MavltGuard" to quit' 2>/dev/null || true
sleep 1
OLD_PIDS="$(pgrep -f '/Applications/MavltGuard.app/Contents/MacOS/mavltguard' || true)"
if [ -n "$OLD_PIDS" ]; then
  kill $OLD_PIDS 2>/dev/null || true
  sleep 1
fi

ditto "$APP_SRC" "$APP_DST"
xattr -cr "$APP_DST"
codesign --force --deep --sign - "$APP_DST"
codesign --verify --deep --strict "$APP_DST"
echo "SIGN_OK"
open "$APP_DST"
sleep 2
pgrep -af '/Applications/MavltGuard.app/Contents/MacOS/mavltguard' || true
