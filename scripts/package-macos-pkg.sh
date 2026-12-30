#!/usr/bin/env bash
# Wrap the exact Tauri app and its matching, unmodified recovery payload.
set -euo pipefail
cd "$(dirname "$0")/.."
version=$(bash scripts/app-version.sh)
arch=$(rustc -vV | awk '/^host:/ {print $2}')
case "$arch" in aarch64-apple-darwin|x86_64-apple-darwin) ;; *) exit 1;; esac
app=${1:-target/release/bundle/macos/Singport.app}
output=${2:-target/release/bundle/pkg/Singport_${version}_${arch%%-*}.pkg}
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/root" "$work/scripts" "$(dirname "$output")"
ditto "$app" "$work/root/Singport.app"
app="$work/root/Singport.app"
plist="$app/Contents/Info.plist"
test "$(plutil -extract CFBundleShortVersionString raw "$plist")" = "$version"
test "$(plutil -extract CFBundleIdentifier raw "$plist")" = app.singport.client
if ! codesign --verify --deep --strict "$app" 2>/dev/null; then
    # Tauri's local bundle may not have an outer signature.
    if codesign -d "$app" 2>&1 | grep -q '^Authority='; then exit 1; fi
    codesign --force --deep --sign - "$app"
fi
codesign --verify --deep --strict "$app"
src=apps/desktop/embedded-cores
install -m 0755 "$src/singport-helper" "$work/scripts/singport-helper"
install -m 0755 "$src/singport-core-sing-box-$arch" "$work/scripts/sing-box"
test "$("$work/scripts/singport-helper" --version)" = "singport-helper $version"
digest() { shasum -a 256 "$1" | cut -d ' ' -f1; }
desktop=$(digest "$app/Contents/MacOS/singport-desktop")
helper=$(digest "$work/scripts/singport-helper")
core=$(digest "$work/scripts/sing-box")
for hash in "$helper" "$core"; do
    LC_ALL=C grep -aFq "$hash" "$app/Contents/MacOS/singport-desktop" || {
        echo "TUN payload differs from desktop recovery payload" >&2
        exit 1
    }
done
install -m 0644 apps/desktop/src/install-tun.sh "$work/scripts/install-tun.sh"
install -m 0755 scripts/macos-pkg/preinstall "$work/scripts/preinstall"
sed -e "s/@DESKTOP_SHA@/$desktop/g" -e "s/@HELPER_SHA@/$helper/g" -e "s/@CORE_SHA@/$core/g" scripts/macos-pkg/postinstall > "$work/scripts/postinstall"
chmod 0755 "$work/scripts/postinstall"
pkgbuild --analyze --root "$work/root" "$work/components.plist"
plutil -replace 0.BundleIsRelocatable -bool NO "$work/components.plist"
# Replace a previous DMG copy or an equal-version installation in place.
# Do not relocate to another copy or merge stale files into the new bundle.
plutil -replace 0.BundleHasStrictIdentifier -bool YES "$work/components.plist"
plutil -replace 0.BundleIsVersionChecked -bool YES "$work/components.plist"
plutil -replace 0.BundleOverwriteAction -string upgrade "$work/components.plist"
pkgbuild --root "$work/root" --component-plist "$work/components.plist" \
    --install-location /Applications --ownership recommended \
    --identifier app.singport.client.pkg --version "$version" \
    --scripts "$work/scripts" "$work/Singport.pkg"
pkgutil --expand-full "$work/Singport.pkg" "$work/check"
codesign --verify --deep --strict "$work/check/Payload/Singport.app"
python3 - "$work/check" <<'PYTHON'
import pathlib, sys, xml.etree.ElementTree as ET
folder = pathlib.Path(sys.argv[1])
info = ET.parse(folder / "PackageInfo").getroot()
assert info.get("install-location") == "/Applications" and info.get("relocatable") == "false"
assert info.find("upgrade-bundle/bundle").get("id") == "app.singport.client"
assert info.find("strict-identifier/bundle").get("id") == "app.singport.client"
assert sorted(p.name for p in (folder / "Payload").iterdir()) == ["Singport.app"]
for step in ("preinstall", "postinstall"):
    assert info.find("scripts/" + step).get("file") == "./" + step
PYTHON
for file in preinstall postinstall install-tun.sh singport-helper sing-box; do
    cmp "$work/scripts/$file" "$work/check/Scripts/$file"
done
mv "$work/Singport.pkg" "$output"
echo "Built $output"
