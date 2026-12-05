#!/bin/sh
# Copies the provisioning profile for a signed macOS build to
# src-tauri/signing/<channel>.provisionprofile (git-ignored), where the Tauri
# config embeds it as Contents/embedded.provisionprofile.
#
#   scripts/prepare-signing.sh dev       # Apple Development, com.murmurvault.desktop.dev
#   scripts/prepare-signing.sh release   # Developer ID, com.murmurvault.desktop
#
# Override the source with MV_DEV_PROFILE / MV_RELEASE_PROFILE. CI writes the
# release profile from the APPLE_PROVISIONING_PROFILE secret instead.
set -eu
channel="${1:?usage: prepare-signing.sh dev|release}"
dir="$HOME/Library/MobileDevice/Provisioning Profiles"
case "$channel" in
  dev) src="${MV_DEV_PROFILE:-$dir/MurmurVault_Desktop_Dev.provisionprofile}" ;;
  release) src="${MV_RELEASE_PROFILE:-$dir/MurmurVault_Desktop_Developer_ID.provisionprofile}" ;;
  *) echo "unknown channel: $channel" >&2; exit 2 ;;
esac
[ -f "$src" ] || { echo "missing provisioning profile: $src" >&2; exit 1; }
out="$(dirname "$0")/../src-tauri/signing"
mkdir -p "$out"
cp "$src" "$out/$channel.provisionprofile"
echo "embedded profile: $channel <- $(basename "$src")"
