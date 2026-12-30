#!/usr/bin/env bash
# Native install test for a disposable Mac with a logged-in desktop user.
set -euo pipefail
cd "$(dirname "$0")/.."
pkg=${1:?expected package path}
[[ $(uname -s) == Darwin && $(id -u) = "$(stat -f %u /dev/console)" ]]
[[ $(id -u) -ge 501 ]]
version=$(bash scripts/app-version.sh)
dest=/Library/PrivilegedHelperTools/singport
policy=/etc/sudoers.d/singport-tun-$(id -u)
app=/Applications/Singport.app
[[ ! -e "$app" && ! -e "$dest" && ! -e "$policy" ]] || {
    echo "Clean macOS runner required; refusing to overwrite an installation" >&2
    exit 1
}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
pkgutil --expand-full "$pkg" "$work/pkg"
# A Finder-installed copy has no package receipt. A stale resource must
# disappear on upgrade and on a repair of the exact same version.
sudo -n ditto "$work/pkg/Payload/Singport.app" "$app"
sudo -n plutil -replace CFBundleVersion -string 0.2.0 "$app/Contents/Info.plist"
sudo -n plutil -replace CFBundleShortVersionString -string 0.2.0 "$app/Contents/Info.plist"
for pass in dmg-upgrade same-version-repair; do
    sudo -n touch "$app/Contents/Resources/stale-test-file"
    if [[ "$pass" = same-version-repair ]]; then
        sudo -n mv "$dest/singport-helper" "$work/missing-helper"
    fi
    sudo -n /usr/sbin/installer -pkg "$pkg" -target /
    test "$(plutil -extract CFBundleShortVersionString raw "$app/Contents/Info.plist")" = "$version"
    test ! -e "$app/Contents/Resources/stale-test-file"
    codesign --verify --deep --strict "$app"
    for binary in singport-helper sing-box; do
        cmp "$work/pkg/Scripts/$binary" "$dest/$binary"
        test "$(stat -f '%u %g %Lp' "$dest/$binary")" = '0 0 755'
    done
    test "$(stat -f '%u %g %Lp' "$policy")" = '0 0 440'
    sudo -n visudo -cf "$policy"
    sudo -n grep -Fx "#$(id -u) ALL=(root) NOPASSWD: $dest/singport-helper tun-stdio" "$policy"
    sudo -n -l -- "$dest/singport-helper" tun-stdio
    test "$("$dest/singport-helper" --version)" = "singport-helper $version"
    "$dest/singport-helper" tun-capabilities | grep -Fx tun-rules-v3
    echo "PASS $pass"
done
