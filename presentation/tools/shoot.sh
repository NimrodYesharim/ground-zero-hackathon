#!/bin/bash
# Headless screenshots of the deck. Nothing opens on screen.
# usage (from the repo root): presentation/tools/shoot.sh <label> <slide.step> [<label> <slide.step> ...]
#   e.g. presentation/tools/shoot.sh s07 7.9 s07a 7.0   -> presentation/screenshots/s07.png ...
# "7.9" = slide 7 with every step shown (the step number is clamped to the slide's last step).
# Set CHROME to your Chrome/Chromium binary if it is not at the macOS default.
set -e
DIR="$(cd "$(dirname "$0")/.." && pwd)"
C="${CHROME:-/Applications/Google Chrome.app/Contents/MacOS/Google Chrome}"
O="$DIR/screenshots"; mkdir -p "$O"
while [ $# -gt 1 ]; do
  "$C" --headless=new --disable-gpu --hide-scrollbars --autoplay-policy=no-user-gesture-required \
    --window-size=1920,1080 --virtual-time-budget=3500 --screenshot="$O/$1.png" "file://$DIR/index.html#$2" >/dev/null 2>&1
  # shrink to 1280 wide when sips (macOS) or ImageMagick is there; otherwise keep 1920
  if command -v sips >/dev/null; then sips -Z 1280 "$O/$1.png" >/dev/null
  elif command -v magick >/dev/null; then magick "$O/$1.png" -resize 1280x "$O/$1.png"; fi
  shift 2
done
