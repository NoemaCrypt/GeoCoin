#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
python="${PYTHON_BIN:-python3}"
case "$(uname -s):$(uname -m)" in
  Linux:x86_64|Linux:amd64) target=linux-x86_64 ;;
  Linux:aarch64|Linux:arm64) target=linux-aarch64 ;;
  Darwin:arm64) target=macos-arm64 ;;
  *) echo "Unsupported portable build host" >&2; exit 2 ;;
esac
if [[ "$target" == linux-* ]]; then
  export GEO_BUILD_DIR="${GEO_BUILD_DIR:-$root/out/build/linux-release-gui-gpu}"
fi
output="${GEOCOIN_RELEASE_DIR:-$root/out/portable}"
mkdir -p "$output" "$root/out/packaging"
output="$(cd "$output" && pwd)"
stage="$(mktemp -d "$root/out/packaging/$target.XXXXXXXX")"
for pair in user:Portable admin:Admin sdk:SDK; do
  profile="${pair%:*}"
  folder="${pair#*:}"
  export OUT_DIR="$stage/$folder" REPORT_PATH="$stage/$profile-dependencies.txt"
  if [[ "$target" == macos-arm64 ]]; then
    export APP_PATH="$output/GeoCoin Core.app" DMG_PATH="$output/GeoCoin-macos-arm64.dmg"
    if [[ "$profile" == user ]]; then
      bash "$root/scripts/package_portable_macos.sh" --profile "$profile" --stage-only --smoke
    else
      bash "$root/scripts/package_portable_macos.sh" --profile "$profile" --stage-only
    fi
  else
    BUNDLE_PROFILE="$profile" GEOCOIN_STAGE_ONLY=1 bash "$root/scripts/package_portable_linux.sh"
  fi
done
"$python" "$root/scripts/check_release_sdk.py" "$stage/SDK"
"$python" "$root/scripts/package_combined_release.py" --stage "$stage" --platform "$target" \
  --output "$output/GeoCoin-$target.tar.gz" --source-commit "$(git -C "$root" rev-parse HEAD)"
