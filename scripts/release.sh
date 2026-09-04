#!/usr/bin/env bash
# release.sh — build, sign, notarize and publish the `secrets` binary to
# GitHub Releases, where the Homebrew tap formula downloads it.
#
# Why a binary release at all: `cargo install` and homebrew-core both build
# from source, which produces an UNSIGNED binary — no Developer ID, no
# keychain-access-groups entitlement, no pinned identifier. That binary gets
# -34018 on every Keychain call and cannot reach a Secure Enclave key. The
# signature is not packaging polish here; it is the load-bearing credential
# the whole vault design authenticates (see sign.sh). So distribution must
# carry the ALREADY-SIGNED Mach-O, and the signature survives zip → download
# → extraction intact because it lives inside the file.
#
# Release home: the PUBLIC quantum-encoding/secrets-vault repo — the crate's
# `repository` link. (This working repo is private, so its release assets
# would 404 for brew's unauthenticated curl.) Full source ships in the
# crates.io package; the release is the signed-binary distribution of it.
#
# Notarization: submitted and waited on (profile `baton-notary`, created once
# by Baton-app/scripts/notary-setup.sh; password backed up in the vault as
# baton-notary-password). A bare executable CANNOT be stapled — stapling
# targets .app/.dmg/.pkg — so Gatekeeper verifies the ticket online if it
# ever asks. In practice brew installs are never quarantined (curl, not a
# browser); notarization here is future-proofing, and Touch ID never needed
# it — the signature is what the vault checks. NOTARIZE=0 skips it.
#
#   scripts/release.sh          # build → sign → notarize → publish
#   NOTARIZE=0 scripts/release.sh
set -euo pipefail
cd "$(dirname "$0")/.."

RELEASE_REPO="quantum-encoding/secrets-vault"
PROFILE="${NOTARY_PROFILE:-baton-notary}"
VERSION="$(grep -m1 '^version' Cargo.toml | sed 's/.*"\(.*\)"/\1/')"
ARCH="$(uname -m)"
NAME="secrets-${VERSION}-macos-${ARCH}"
OUT="target/release-artifacts"
BIN="target/release/secrets"

echo "=== build + sign ($VERSION, $ARCH) ==="
cargo build --release
./sign.sh

echo "=== pre-flight: Developer ID + hardened runtime + timestamp (notarization requires all three) ==="
codesign -dv --verbose=2 "$BIN" 2>&1 | grep -iE 'Authority=Developer ID|TeamIdentifier|Timestamp|flags.*runtime' \
  || { echo "!! signature is not notarizable — check sign.sh" >&2; exit 1; }

echo "=== package ==="
rm -rf "$OUT"; mkdir -p "$OUT/$NAME"
cp "$BIN" "$OUT/$NAME/secrets"
( cd "$OUT" && /usr/bin/ditto -c -k --keepParent "$NAME" "$NAME.zip" )
( cd "$OUT" && shasum -a 256 "$NAME.zip" > "$NAME.zip.sha256" )
cat "$OUT/$NAME.zip.sha256"

if [ "${NOTARIZE:-1}" != "0" ]; then
  echo "=== notarizing (waits for Apple's verdict) ==="
  xcrun notarytool submit "$OUT/$NAME.zip" --keychain-profile "$PROFILE" --wait
else
  echo "=== notarization SKIPPED (NOTARIZE=0) ==="
fi

echo "=== publish to $RELEASE_REPO ==="
if gh release view "v$VERSION" -R "$RELEASE_REPO" >/dev/null 2>&1; then
  gh release upload "v$VERSION" -R "$RELEASE_REPO" --clobber \
    "$OUT/$NAME.zip" "$OUT/$NAME.zip.sha256"
else
  gh release create "v$VERSION" -R "$RELEASE_REPO" \
    --title "secrets v$VERSION (signed binary)" \
    --notes "Developer-ID-signed \`secrets\` CLI, macOS ${ARCH}. The signature is load-bearing: it is what lets the binary reach the biometric Keychain and the Secure Enclave envelope key — a source build cannot (\`-34018\`). Source: the [secrets-vault crate](https://crates.io/crates/secrets-vault) (this repo hosts the v1 lineage plus binary releases). Install: \`brew install quantum-encoding/tap/secrets\`." \
    "$OUT/$NAME.zip" "$OUT/$NAME.zip.sha256"
fi

echo
echo "released: https://github.com/$RELEASE_REPO/releases/tag/v$VERSION"
echo "formula sha256: $(cut -d' ' -f1 "$OUT/$NAME.zip.sha256")"
