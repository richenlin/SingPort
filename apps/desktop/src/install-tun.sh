# Embedded in the desktop executable. Only the OS authorization dialog elevates this script.
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
umask 077
src=$1
uid=$4
case "$uid" in ''|0|*[!0-9]*) exit 1;; esac
[ "$(id -u)" = 0 ]
case "$(uname -s)" in
 Darwin) base=/Library/PrivilegedHelperTools; group=wheel
    metadata() { stat -f '%u %Lp' "$1"; }
    digest() { shasum -a 256 "$1"; };;
 Linux) base=/usr/local/libexec; group=root
    metadata() { stat -c '%u %a' "$1"; }
    digest() { sha256sum "$1"; };;
 *) exit 1;;
esac
# Never write through a symlink or a user-controlled parent.
trusted_dir() {
    [ ! -L "$1" ] && [ -d "$1" ] || exit 1
    if [ "$group" = wheel ]; then
        acl=$(ls -lde "$1")
        case "$acl" in *" allow "*) exit 1;; esac
    fi
    set -- $(metadata "$1")
    [ "$1" = 0 ] && [ "$((0$2 & 022))" = 0 ] || exit 1
}
ensure_dir() {
    if [ ! -e "$1" ]; then mkdir -m 0755 "$1"; fi
    trusted_dir "$1"
}
if [ "$group" = wheel ]; then trusted_dir /Library; else trusted_dir /usr; ensure_dir /usr/local; fi
ensure_dir "$base"
dest=$base/singport
ensure_dir "$dest"
trusted_dir /etc/sudoers.d
stage=$(mktemp -d "$dest/.install.XXXXXXXX")
policy=$(mktemp /etc/sudoers.d/.singport.XXXXXXXX)
trap 'rm -rf "$stage"; rm -f "$policy"' EXIT
for name in singport-helper sing-box; do
    file=$stage/$name
    [ -f "$src/$name" ] && [ ! -L "$src/$name" ] || exit 1
    cat "$src/$name" > "$file"
    expected=$2
    if [ "$name" = sing-box ]; then expected=$3; fi
    [ "$(digest "$file" | cut -d ' ' -f1)" = "$expected" ] || exit 1
    chown root:"$group" "$file"
    chmod 0755 "$file"
    [ ! -d "$dest/$name" ] && [ ! -L "$dest/$name" ] || exit 1
done
cmd="$dest/singport-helper tun-stdio"
rule=/etc/sudoers.d/singport-tun-"$uid"
[ ! -L "$rule" ] && [ ! -d "$rule" ] || exit 1
printf 'Defaults!%s !use_pty\n#%s ALL=(root) NOPASSWD: %s\n' "$dest/singport-helper" "$uid" "$cmd" > "$policy"
chown root:"$group" "$policy"
chmod 0440 "$policy"
visudo -cf "$policy"
mv -f "$stage/sing-box" "$dest/sing-box"
mv -f "$stage/singport-helper" "$dest/singport-helper"
mv -f "$policy" "$rule"
