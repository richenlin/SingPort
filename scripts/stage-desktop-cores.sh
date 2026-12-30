#!/usr/bin/env bash
# Stage the native Tauri sidecar from the checksum-verified upstream release archive.
set -euo pipefail
cd "$(dirname "$0")/.."
triple=$(rustc -vV | awk '/^host:/ {print $2}')
case "$triple" in
  *-apple-darwin|*-unknown-linux-gnu) ext= ;;
  *-pc-windows-msvc) ext=.exe ;;
  *) echo "Unsupported desktop target: $triple" >&2; exit 1 ;;
esac
cargo build --locked -p singport-cli
work=$(mktemp -d)
stage=$(mktemp -d apps/desktop/.embedded-cores.XXXXXX)
trap 'rm -rf -- "$work" "$stage"' EXIT
mkdir -p "$stage/licenses"
download() {
  local attempt
  for attempt in 1 2 3; do
    if "./target/debug/singport$ext" --home "$work/sing-box" install sing-box; then
      return 0
    fi
    if (( attempt < 3 )); then sleep "$((attempt * 2))"; fi
  done
  return 1
}
download
install -m 0755 "$work/sing-box/data/cores/sing-box$ext" "$stage/singport-core-sing-box-$triple$ext"
cp "$work/sing-box/data/cores/sing-box-LICENSE" "$stage/licenses/"
cargo build --locked --release -p singport-helper
if [[ "$triple" == *-pc-windows-msvc ]]; then
  install -m 0644 "$work/sing-box/data/cores/libcronet.dll" "$stage/libcronet.dll"
  case "$triple" in
    x86_64-*) wintun_arch=amd64 ;;
    aarch64-*) wintun_arch=arm64 ;;
    i686-*) wintun_arch=x86 ;;
    *) echo "Unsupported Wintun architecture: $triple" >&2; exit 1 ;;
  esac
  wintun_zip="$work/wintun.zip"
  curl --fail --location --retry 3 --output "$wintun_zip" https://www.wintun.net/builds/wintun-0.14.1.zip
  printf '%s  %s\n' 07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51 "$wintun_zip" | sha256sum -c -
  mkdir -p "$stage/windows-tun"
  unzip -p "$wintun_zip" "wintun/bin/$wintun_arch/wintun.dll" > "$stage/windows-tun/wintun.dll"
  unzip -p "$wintun_zip" wintun/LICENSE.txt > "$stage/windows-tun/Wintun-LICENSE.txt"
  install -m 0755 target/release/singport-helper.exe "$stage/windows-tun/singport-helper.exe"
  install -m 0755 "$work/sing-box/data/cores/sing-box.exe" "$stage/windows-tun/sing-box.exe"
  if [[ -n ${V2RAYR_WINDOWS_THUMBPRINT:-} ]]; then
    pwsh -NoProfile -File scripts/sign-windows-components.ps1 -Stage "$stage"
    # The embedded repair payload reuses the ordinary core for TUN.
    cp "$stage/windows-tun/sing-box.exe" "$stage/singport-core-sing-box-$triple$ext"
  fi
  helper_version=$(./target/release/singport-helper.exe --version | tr -d '\r')
  [[ "$helper_version" == "singport-helper $(bash scripts/app-version.sh)" ]] || {
    echo "Unexpected Windows helper version: $helper_version" >&2
    exit 1
  }
  (
    cd "$stage/windows-tun"
    printf '%s\n' "$helper_version"
    sha256sum --binary singport-helper.exe sing-box.exe wintun.dll
  ) > "$stage/windows-tun/bundle-v2.sha256"
else
  install -m 0755 target/release/singport-helper "$stage/singport-helper"
fi
rm -rf -- apps/desktop/embedded-cores
mv "$stage" apps/desktop/embedded-cores
