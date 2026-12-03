#!/usr/bin/env bash
set -euo pipefail
set +x

if [[ "${GITHUB_ACTIONS:-}" != "true" ]]; then
    echo "This script prepares an isolated GitHub Actions self-signing keychain." >&2
    exit 1
fi
: "${RUNNER_TEMP:?RUNNER_TEMP is required}"
: "${GITHUB_ENV:?GITHUB_ENV is required}"

if [[ -z "${CROSSDESK_UPDATE_PRIVATE_KEY:-}" ]]; then
    echo "CROSSDESK_UPDATE_PRIVATE_KEY is not set; falling back to ad-hoc macOS signing." >&2
    exit 0
fi

CERT_CN="CrossDesk Self-Signed"
SIGNING_DIR="$RUNNER_TEMP/crossdesk-macos-signing"
KEYCHAIN_PATH="$SIGNING_DIR/signing.keychain-db"
CERT_PEM="$SIGNING_DIR/self-sign.crt"
KEY_PEM="$SIGNING_DIR/self-sign.key"
SELF_P12="$SIGNING_DIR/self-sign.p12"

umask 077
mkdir -p "$SIGNING_DIR"
cleanup_setup() {
    local status=$?
    rm -f "$KEY_PEM" "$SELF_P12"
    if [[ "$status" -ne 0 ]]; then
        security delete-keychain "$KEYCHAIN_PATH" >/dev/null 2>&1 || true
        rm -rf "$SIGNING_DIR"
    fi
    exit "$status"
}
trap cleanup_setup EXIT

CERT_SHA1="$(python3 .github/scripts/derive_macos_self_sign_cert.py \
    --cert-out "$CERT_PEM" \
    --key-out "$KEY_PEM" \
    --cn "$CERT_CN")"

P12_PASSWORD="$(openssl rand -hex 24)"
if openssl pkcs12 -export -legacy \
    -inkey "$KEY_PEM" -in "$CERT_PEM" \
    -name "$CERT_CN" -passout "pass:$P12_PASSWORD" -out "$SELF_P12" 2>/dev/null; then
    :
else
    openssl pkcs12 -export \
        -inkey "$KEY_PEM" -in "$CERT_PEM" \
        -name "$CERT_CN" -passout "pass:$P12_PASSWORD" -out "$SELF_P12"
fi

KEYCHAIN_PASSWORD="$(openssl rand -hex 32)"
security create-keychain -p "$KEYCHAIN_PASSWORD" "$KEYCHAIN_PATH"
security set-keychain-settings -lut 21600 "$KEYCHAIN_PATH"
security unlock-keychain -p "$KEYCHAIN_PASSWORD" "$KEYCHAIN_PATH"

EXISTING_KEYCHAINS="$(security list-keychains -d user)"
KEYCHAIN_SEARCH_LIST=()
while IFS= read -r existing_keychain; do
    [[ -n "$existing_keychain" && "$existing_keychain" != "$KEYCHAIN_PATH" ]] || continue
    KEYCHAIN_SEARCH_LIST+=("$existing_keychain")
done <<< "$(printf '%s\n' "$EXISTING_KEYCHAINS" | sed -E 's/^[[:space:]]*"(.*)"[[:space:]]*$/\1/')"
security list-keychains -d user -s "$KEYCHAIN_PATH" \
    ${KEYCHAIN_SEARCH_LIST[@]+"${KEYCHAIN_SEARCH_LIST[@]}"}

security import "$SELF_P12" -P "$P12_PASSWORD" \
    -t cert -f pkcs12 -k "$KEYCHAIN_PATH" \
    -T /usr/bin/codesign
security set-key-partition-list -S apple-tool:,apple:,codesign: -s \
    -k "$KEYCHAIN_PASSWORD" "$KEYCHAIN_PATH" >/dev/null

# Trust the self-signed certificate on this ephemeral CI runner so codesign
# validates the chain cleanly when sealing the app bundle.
sudo security add-trusted-cert -d -r trustRoot -p codeSign \
    -k /Library/Keychains/System.keychain "$CERT_PEM"

if ! security find-identity -v -p codesigning "$KEYCHAIN_PATH" | grep -Fq "$CERT_SHA1"; then
    echo "Self-signed code signing identity ($CERT_SHA1) was not recognized as valid." >&2
    security find-identity -p codesigning "$KEYCHAIN_PATH" >&2 || true
    exit 1
fi

{
    printf 'CROSSDESK_MACOS_KEYCHAIN=%s\n' "$KEYCHAIN_PATH"
    printf 'CROSSDESK_MACOS_SIGN_IDENTITY=%s\n' "$CERT_CN"
} >> "$GITHUB_ENV"

echo "Prepared deterministic self-signed macOS code signing identity: $CERT_CN ($CERT_SHA1)"
