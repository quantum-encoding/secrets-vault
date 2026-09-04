#!/usr/bin/env bash
# End-to-end test of the envelope enrollment ceremony (ENVELOPE_DESIGN.md §2),
# via an `expect` PTY. The .exp asserts: recovery key shown once, paste-back
# proof required (wrong key refused), masking, the recovery key actually opens
# the vault, and three mistyped keys fail closed. This wrapper adds the
# headless follow-ups: fail-closed with no TTY, and the on-disk artifacts.
#
# Runs against a throwaway SECRETS_DIR with SECRETS_NO_KEYCHAIN=1 (recovery-only
# enrollment — the real Keychain and Secure Enclave are never touched) and no
# SECRETS_MASTER_KEY, so the interactive path actually executes. Skips cleanly
# if `expect` isn't installed.
#
#   cargo build --release && tests/enroll_ceremony.sh
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${SECRETS_BIN:-$ROOT/target/release/secrets}"

command -v expect >/dev/null 2>&1 || { echo "SKIP: expect not installed"; exit 0; }
[ -x "$BIN" ] || { echo "FAIL: binary not found at $BIN (run: cargo build --release)"; exit 1; }

TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
export SECRETS_BIN="$BIN"
export SECRETS_DIR="$TMP"
export SECRETS_NO_KEYCHAIN=1
unset SECRETS_MASTER_KEY 2>/dev/null || true
unset SECRETS_PASSPHRASE 2>/dev/null || true

# 1-5. The PTY ceremony (see enroll_ceremony.exp).
expect "$ROOT/tests/enroll_ceremony.exp"

# 6. The artifacts: an envelope vault (kdf 0x02) + the recovery blob; under
#    SECRETS_NO_KEYCHAIN there must be NO master.se.
[ "$(head -c 6 "$TMP/vault.qvlt" | tail -c 1 | xxd -p)" = "02" ] \
  || { echo "FAIL: vault kdf byte is not 0x02"; exit 1; }
[ -f "$TMP/master.recovery" ] || { echo "FAIL: no master.recovery"; exit 1; }
[ ! -f "$TMP/master.se" ] || { echo "FAIL: master.se written despite SECRETS_NO_KEYCHAIN"; exit 1; }
echo "PASS: envelope artifacts correct (kdf 0x02, recovery blob, no SE blob)"

# 7. Headless (no TTY, no env key): fail closed, exit non-zero, no value.
if OUT="$("$BIN" get ENROLL_TEST </dev/null 2>/dev/null)"; then
  echo "FAIL: headless read released a value with no key source"; exit 1
fi
[ -z "${OUT:-}" ] || { echo "FAIL: headless read printed something"; exit 1; }
echo "PASS: headless read fails closed"
