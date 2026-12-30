#!/usr/bin/env bash
# Build the app for this machine and put every deliverable in dist/:
#
#   dist/singport-desktop[.exe]   desktop shell (the portable/test build with --no-bundle)
#   dist/singport-core-sing-box[.exe]  kernel sidecar the portable build loads
#   dist/core-licenses/           kernel licence texts
#   dist/windows-tun/             TUN helper bundle (Windows): deployable from the app
#   dist/singport[.exe]           command line client
#   dist/*.msi|*.pkg|*.exe|...    installers (bundled build)
#   dist/SHA256SUMS               checksums of the files above
#
# All build output lives in the root target/ directory (see .cargo/config.toml).
#
# CI runs this on macOS, Windows, and Linux after a merge to main. A pull
# request only compiles the app: scripts/package-desktop.sh --no-bundle
# --no-stage reuses the cores already staged in apps/desktop/embedded-cores.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"

bundle=1
stage=1
extra=()
while [[ $# -gt 0 ]]; do
  case $1 in
    --no-bundle)
      bundle=0
      shift
      ;;
    --no-stage)
      stage=0
      shift
      ;;
    *)
      extra+=("$1")
      shift
      ;;
  esac
done

if ! command -v pnpm >/dev/null 2>&1; then
  echo "pnpm is required to package the desktop app" >&2
  exit 1
fi
if ! command -v cargo >/dev/null 2>&1; then
  echo "cargo is required to package the desktop app" >&2
  exit 1
fi

exe=
case "$(uname -s)" in
  MINGW* | MSYS* | CYGWIN*) exe=.exe ;;
esac

pnpm --dir ui install --frozen-lockfile
pnpm --dir ui build
if (( stage == 1 )); then
  bash scripts/stage-desktop-cores.sh
elif [[ ! -d apps/desktop/embedded-cores ]] || ! compgen -G "apps/desktop/embedded-cores/*singport-core-sing-box*" >/dev/null; then
  echo "--no-stage needs the cores already staged in apps/desktop/embedded-cores" >&2
  exit 1
fi

tauri="$root/ui/node_modules/.bin/tauri"
if [[ ! -e "$tauri" ]]; then
  echo "missing $tauri; ui dependencies did not install the Tauri CLI" >&2
  exit 1
fi

# macOS system Bash treats an empty array as unbound under set -u.
# The bundle version is the root workspace version, not tauri.conf.json.
version=$(bash "$root/scripts/app-version.sh")
args=(build --config "{\"version\":\"$version\"}")
if (( bundle == 0 )); then
  args+=(--no-bundle)
elif [[ $(uname -s) == Darwin ]]; then
  # Finder drag-install cannot run the privileged TUN deployment step.
  args+=(--bundles app)
fi
if (( ${#extra[@]} > 0 )); then
  args+=("${extra[@]}")
fi
# Drop the previous staged resources so a licence or resource that was removed
# never stays in the fresh build. The sidecar itself is copied from the staged
# cores below, because tauri only refreshes target/release when it recompiles.
rm -rf target/release/core-licenses target/release/_up_ target/release/windows-tun
(
  cd apps/desktop
  "$tauri" "${args[@]}"
)
cargo build --locked --release -p singport-cli

mkdir -p dist
cp -f "target/release/singport-desktop$exe" "dist/singport-desktop$exe"
cp -f "target/release/singport$exe" "dist/singport$exe"
# The unbundled build is a portable release: the kernel has to sit next to the
# executable (CoreBinaries::discover_with_bundle looks for it there).
triple=$(rustc -vV | awk '/^host:/ {print $2}')
core_src="apps/desktop/embedded-cores/singport-core-sing-box-$triple$exe"
if [[ ! -f $core_src ]]; then
  core_src="target/release/singport-core-sing-box$exe"
fi
if [[ ! -f $core_src ]]; then
  echo "missing the sing-box sidecar for the portable build" >&2
  exit 1
fi
cp -f "$core_src" "dist/singport-core-sing-box$exe"
rm -rf dist/core-licenses
cp -r apps/desktop/embedded-cores/licenses dist/core-licenses
if [[ "$triple" == *-pc-windows-msvc ]]; then
  cp -f apps/desktop/embedded-cores/libcronet.dll dist/libcronet.dll
  rm -rf dist/windows-tun
  cp -r apps/desktop/embedded-cores/windows-tun dist/windows-tun
fi

if (( bundle == 1 )); then
  if [[ "$triple" == *-apple-darwin ]]; then
    pkg="target/release/bundle/pkg/Singport_${version}_${triple%%-*}.pkg"
    bash scripts/package-macos-pkg.sh target/release/bundle/macos/Singport.app "$pkg"
    installers=("$pkg")
  else
    shopt -s nullglob
    installers=(
      target/release/bundle/msi/*.msi
      target/release/bundle/nsis/*.exe
      target/release/bundle/deb/*.deb
      target/release/bundle/rpm/*.rpm
      target/release/bundle/appimage/*.AppImage
    )
    shopt -u nullglob
  fi
  if (( ${#installers[@]} == 0 )); then
    echo "tauri build produced no installers" >&2
    exit 1
  fi
  seen_ext=" "
  for installer in "${installers[@]}"; do
    ext=${installer##*.}
    case $seen_ext in
      *" $ext "*) ;;
      *)
        for stale in dist/*."$ext"; do
          [[ "$ext" != pkg || $(basename "$stale") == Singport_*.pkg ]] || continue
          [[ -e $stale ]] || continue
          # Never remove the bare test-build programs.
          case $(basename "$stale") in
            singport | singport.exe | singport-desktop | singport-desktop.exe | singport-core-sing-box | singport-core-sing-box.exe) continue ;;
          esac
          rm -f "$stale"
        done
        seen_ext="$seen_ext$ext "
        ;;
    esac
    cp -f "$installer" "dist/$(basename "$installer")"
  done
fi

list=()
for candidate in dist/*; do
  [[ -f $candidate ]] || continue
  [[ $(basename "$candidate") == SHA256SUMS ]] && continue
  list+=("$(basename "$candidate")")
done
(
  cd dist
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${list[@]}"
  else
    shasum -a 256 "${list[@]}"
  fi
) > dist/SHA256SUMS
echo "deliverables written to dist/"
printf '  %s\n' "${list[@]}"
