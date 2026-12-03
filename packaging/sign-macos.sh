#!/usr/bin/env bash
set -euo pipefail

archive=${1:?usage: bash packaging/sign-macos.sh unsigned-app.tar.gz output.dmg}
dmg=${2:?usage: bash packaging/sign-macos.sh unsigned-app.tar.gz output.dmg}
: "${APPLE_CERT_P12_BASE64:?Set the Developer ID Application certificate export.}"
: "${APPLE_CERT_PASSWORD:?Set the certificate export password.}"
: "${APPLE_SIGN_IDENTITY:?Set the Developer ID Application certificate identity.}"
: "${APPLE_NOTARY_KEY_BASE64:?Set the App Store Connect API key.}"
: "${APPLE_NOTARY_KEY_ID:?Set the App Store Connect API key ID.}"
: "${APPLE_NOTARY_ISSUER_ID:?Set the App Store Connect API issuer ID.}"

umask 077
work=$(mktemp -d)
keychain="$work/kybervault.keychain-db"
cleanup() {
  security delete-keychain "$keychain" >/dev/null 2>&1 || true
  rm -rf -- "$work"
}
trap cleanup EXIT

printf '%s' "$APPLE_CERT_P12_BASE64" | base64 -D > "$work/certificate.p12"
printf '%s' "$APPLE_NOTARY_KEY_BASE64" | base64 -D > "$work/AuthKey.p8"
keychain_password=$(openssl rand -hex 32)
security create-keychain -p "$keychain_password" "$keychain"
security set-keychain-settings -lut 1800 "$keychain"
security unlock-keychain -p "$keychain_password" "$keychain"
security import "$work/certificate.p12" -k "$keychain" \
  -P "$APPLE_CERT_PASSWORD" -T /usr/bin/codesign >/dev/null
security set-key-partition-list -S apple-tool:,apple:,codesign: -s \
  -k "$keychain_password" "$keychain" >/dev/null

mkdir -p "$work/image" "$(dirname "$dmg")"
tar -xzf "$archive" -C "$work/image"
app="$work/image/KyberVault.app"
codesign --force --keychain "$keychain" --sign "$APPLE_SIGN_IDENTITY" \
  --options runtime --timestamp "$app"
codesign --verify --deep --strict --verbose=2 "$app"
ln -s /Applications "$work/image/Applications"
hdiutil create -volname KyberVault -srcfolder "$work/image" -format UDZO "$dmg"
codesign --force --keychain "$keychain" --sign "$APPLE_SIGN_IDENTITY" --timestamp "$dmg"

credentials=(--key "$work/AuthKey.p8" --key-id "$APPLE_NOTARY_KEY_ID" --issuer "$APPLE_NOTARY_ISSUER_ID")
if ! xcrun notarytool submit "$dmg" "${credentials[@]}" --wait --timeout 20m \
  --output-format json > "$work/notary-result.json"; then
  cat "$work/notary-result.json" >&2
  exit 1
fi
if [[ $(plutil -extract status raw -o - "$work/notary-result.json") != Accepted ]]; then
  submission=$(plutil -extract id raw -o - "$work/notary-result.json")
  xcrun notarytool log "$submission" "${credentials[@]}" >&2
  exit 1
fi
xcrun stapler staple "$dmg"
xcrun stapler validate "$dmg"
codesign --verify --verbose=2 "$dmg"
spctl --assess --type open --context context:primary-signature --verbose=2 "$dmg"
