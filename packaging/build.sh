#!/usr/bin/env bash
set -euo pipefail

tag=${1:?usage: bash packaging/build.sh vX.Y.Z, vX.Y.Z-alpha.N, vX.Y.Z-beta.N or main-<commit-sha>}
if [[ $tag =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
  version=${tag#v}
  debian_version=$version
elif [[ $tag =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)-(alpha|beta)\.([1-9][0-9]*)$ ]]; then
  stage=${BASH_REMATCH[4]}
  sequence=${BASH_REMATCH[5]}
  version=${tag#v}
  version=${version%-*}
  debian_version="$version~${stage}${sequence}"
elif [[ $tag =~ ^main-[0-9a-f]{40}$ ]]; then
  # Native package metadata requires a numeric version; the full commit remains
  # in the filename and in the application's displayed version.
  version=0.0.0
  debian_version=$version
else
  echo 'Expected vX.Y.Z, vX.Y.Z-alpha.N, vX.Y.Z-beta.N or main-<40 lowercase hex commit SHA>.' >&2
  exit 1
fi

cd "$(dirname "${BASH_SOURCE[0]}")/.."
root=$PWD
target_os=$(go env GOOS)
target_arch=$(go env GOARCH)
if [[ $target_os != "$(go env GOHOSTOS)" || $target_arch != "$(go env GOHOSTARCH)" ]]; then
  echo 'Package KyberVault on a native runner.' >&2
  exit 1
fi

scratch=$(mktemp -d)
resource=
cleanup() {
  if [[ -n $resource ]]; then
    rm -f -- "$resource"
  fi
  rm -rf -- "$scratch"
}
trap cleanup EXIT
mkdir -p dist
build_number=${BUILD_NUMBER:-0}
if [[ ! $build_number =~ ^(0|[1-9][0-9]*)$ ]]; then
  echo 'BUILD_NUMBER must be a non-negative integer.' >&2
  exit 1
fi
linker_flags="-s -w -X main.Version=$tag -X main.BuildNumber=$build_number"
export CGO_ENABLED=1

case "$target_os/$target_arch" in
  windows/amd64)
    resource_path=cmd/kybervault/rsrc_windows_amd64.syso
    if [[ -e $resource_path || -L $resource_path ]]; then
      echo "Remove or move the existing resource at $resource_path before packaging." >&2
      exit 1
    fi
    resource=$resource_path
    windres -I packaging -i packaging/kybervault.rc -O coff -o "$resource"
    go build -mod=readonly -trimpath \
      -ldflags "$linker_flags -H windowsgui -linkmode external -extldflags -static" \
      -o "dist/KyberVault-$tag-windows-amd64.exe" ./cmd/kybervault
    ;;
  darwin/amd64|darwin/arm64)
    contents="$scratch/KyberVault.app/Contents"
    mkdir -p "$contents/MacOS" "$contents/Resources"
    MACOSX_DEPLOYMENT_TARGET=15.0 go build -mod=readonly -trimpath \
      -ldflags "$linker_flags" -o "$contents/MacOS/kybervault" ./cmd/kybervault
    install -m 0644 packaging/kybervault.icns "$contents/Resources/KyberVault.icns"
    install -m 0644 LICENSE NOTICE "$contents/Resources/"
    sed "s/@VERSION@/$version/g" packaging/Info.plist > "$contents/Info.plist"
    plutil -lint "$contents/Info.plist"
    # Go signs the arm64 Mach-O at link time, before the bundle resources exist.
    # Seal the completed bundle so its ad-hoc signature is internally valid.
    codesign --force --sign - --identifier fr.crdf.kybervault "$scratch/KyberVault.app"
    codesign --verify --deep --strict --verbose=2 "$scratch/KyberVault.app"
    tar -czf "dist/KyberVault-$tag-macos-$target_arch-unsigned.tar.gz" -C "$scratch" KyberVault.app
    ;;
  linux/amd64)
    package="$scratch/debian"
    standalone="KyberVault-$tag-linux-amd64"
    mkdir -p "$package/DEBIAN" "$package/usr/bin" "$scratch/$standalone"
    go build -mod=readonly -trimpath -ldflags "$linker_flags" \
      -o "$package/usr/bin/kybervault" ./cmd/kybervault
    install -D -m 0644 packaging/kybervault.desktop "$package/usr/share/applications/kybervault.desktop"
    install -D -m 0644 cmd/kybervault/assets/logo.png "$package/usr/share/icons/hicolor/512x512/apps/kybervault.png"
    install -D -m 0644 LICENSE "$package/usr/share/doc/kybervault/copyright"
    install -m 0644 NOTICE "$package/usr/share/doc/kybervault/NOTICE"
    sed "s/@VERSION@/$debian_version/g" packaging/debian.control > "$package/DEBIAN/control"
    dpkg-deb --root-owner-group --build "$package" "dist/$standalone.deb"
    install -m 0755 "$package/usr/bin/kybervault" "$scratch/$standalone/kybervault"
    install -m 0644 LICENSE NOTICE "$scratch/$standalone/"
    tar -czf "$root/dist/$standalone.tar.gz" -C "$scratch" "$standalone"
    ;;
  *)
    printf 'Packaging is unavailable for %s/%s.\n' "$target_os" "$target_arch" >&2
    exit 1
    ;;
esac

install -m 0644 LICENSE NOTICE dist/
