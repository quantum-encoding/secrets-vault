# ENVELOPE_DESIGN.md — the vault master key without a passphrase

Goal 433054CE. Status: shipped in v2.5. Companion to `QVLT2_SPEC.md` (container
format) and `LEASE_DESIGN.md` (the tap-free lease this design deliberately mirrors).

## 1. What changed and why

The QVLT v2 master secret used to be `PBKDF2(passphrase, salt)`. That anchors the
whole vault to a human-memorable string: its entropy is whatever a human can retain,
the KDF is an arms race against GPU hours, and the passphrase itself is a
whole-vault unlock artifact that must exist — in a keychain item, in a TTY buffer,
in `SECRETS_PASSPHRASE` — somewhere software can touch it.

The envelope design replaces derivation with **wrapping**:

- The **vault master key (VMK)** is 32 random bytes. Full entropy, no KDF anywhere
  (`MasterSecret::from_raw_key`; header KDF id `0x02`, spec §4). The container is
  byte-for-byte the same QVLT v2 otherwise — the lease path proved this shape.
- The VMK is wrapped to two independent recipients:
  1. **A Secure Enclave P-256 key** (macOS). Private key born and resident in the
     enclave. The ACL is `PrivateKeyUsage | UserPresence` by default and
     `PrivateKeyUsage | BiometryCurrentSet` in strict mode — strict **replaces** the
     presence constraint, it does not add to it. That distinction is load-bearing:
     `SecAccessControlCreateWithFlags` ORs presence constraints unless
     `kSecAccessControlAnd` is passed, so a key created with both flags set would
     still open on a device passcode, i.e. a weaker ACL than the one that ships.
     Read the default constraint literally, too: `kSecAccessControlUserPresence`
     means "a human is here" — it is satisfied by Touch ID **or** an unlocked paired
     Apple Watch **or** the device passcode, not by a fingerprint alone. Strict mode
     is what narrows the tap to the enrolled biometry set, at the price of
     self-invalidating when that set changes (§2). Either way the key is
     reachable only by binaries signed with the team-prefixed
     `keychain-access-groups` entitlement — which is profile-free, so plain
     Developer ID suffices (proven by `__se-probe` before anything depended on
     it). Wrapping uses the public key and needs no tap; unwrapping is an SE
     decrypt and fires the presence prompt above.
     ECIES: `kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM`.
  2. **A recovery key**: 256 random bits the operator keeps offline. AES-256-GCM
     wraps the VMK under it (AAD `qvlt2:recovery`). No KDF here either — the
     recovery key is full-entropy, so there is nothing to stretch and nothing to
     phish that a human "knows".

The passphrase is retired. Legacy (KDF `0x01`) vaults keep opening — with a
migrate hint on every read — until `secrets migrate` moves them over.

## 2. Recovery is a routine path, not an exotic one

Two facts make the recovery key load-bearing rather than break-glass:

- **SE keys do not survive hardware.** A wipe, a logic-board swap, or migration to
  a new Mac loses the enclave key, and it does not transfer.
- **A strict (`BiometryCurrentSet`) key self-invalidates when the fingerprint
  enrollment set changes.** Adding a finger in System Settings destroys the tap
  path, unprompted.

Hence the **enrollment ceremony**: the recovery key is displayed exactly once and
must be **typed back before anything is committed**. A recovery key that was never
round-tripped is a vault with an expiry date nobody chose. The codec makes the
round trip humane: Crockford base32, 13 groups of 4 symbols plus a mod-37 check
symbol; decoding normalizes case, separators, and the O→0 / I,L→1 confusables, so
a mistyped symbol fails at entry with a precise message — not at disaster time
with a bare AEAD error. (The check symbol is a typo net; the GCM tag on the
recovery blob remains the integrity boundary.)

## 3. On-disk artifacts (in `SECRETS_DIR`, both 0600, atomic writes)

```text
master.recovery   "QREC1" ‖ nonce(12) ‖ AES-256-GCM(VMK)(32) ‖ tag(16)     AAD "qvlt2:recovery"
master.se         "QSE1"  ‖ ECIES ciphertext (113 B for a 32-byte plaintext)
```

The SE keychain key's application tag is **per-vault-directory**
(`io.quantumencoding.secrets.vmk:` + hex(SHA-256(canonical dir)[..8])). Keychain
state is user-global; vaults are not — without this, enrolling a throwaway
`SECRETS_DIR` vault would destroy the real vault's SE key. The same reasoning
gates every user-global mutation (`keychain::delete`, the Windows DPAPI entry)
to the interactive, non-test path.

`master.se` on disk is safe: only the entitled binary can reach the SE key, and
only past its presence ACL. `master.recovery` on disk is safe: the recovery key
exists nowhere on the machine.

## 4. Acquisition order (KDF `0x02` vaults)

`SECRETS_MASTER_KEY` (64 hex; test fuel ONLY — honoured beside `SECRETS_DIR`,
loudly ignored otherwise, malformed = hard stop, scrubbed from every `exec`
child; the same hazard class as `SECRETS_PASSPHRASE` was, renamed, not removed)
→ Secure Enclave unwrap (Touch ID; strict = zero-reuse LAContext) [Windows:
DPAPI + Hello, VMK as hex through the existing QSWK1 blob] → recovery key at a
TTY (3 attempts) → fail closed. `SECRETS_NO_KEYCHAIN` skips the platform
keystore read (PTY tests) — read-side only, removing a source can only make
acquisition stricter.

## 5. Verbs

| Verb | On an envelope vault |
|---|---|
| first use (TTY) | enrollment ceremony → vault born KDF `0x02` |
| first use (env key) | headless throwaway vault, no envelope files |
| `unlock` | establish/repair the tap path: VMK from wherever it still can, PROVEN to open the vault, then (re)wrapped. `--strict` flips the SE ACL. |
| `lock` | broker ended, leases revoked. **SE key untouched** — lock is the frequent, safe, reversible verb. |
| `seal` | destroy the tap path. Typed confirmation, then the pasted recovery key must unwrap the VMK **and** open the vault BEFORE anything is deleted (replace-before-remove). `master.recovery` stays; `unlock` re-enrolls. |
| `migrate` | pbkdf2 → envelope: one passphrase acquisition, ceremony, re-encrypt under the VMK, registry under the new key, old keychain passphrase item removed (interactive path only). |
| `rekey` | fresh VMK + fresh salt + **new recovery key** (full ceremony) + SE rewrap; broker/leases die first. The old recovery key is announced useless. |
| `session` | parent acquires the master and pipes 64 hex chars to the broker — the passphrase never crosses a process boundary again (spec §6). |

`lock` vs `seal` is deliberate verb-splitting: the old `lock` was a cache
eviction (reversible by retyping the passphrase); an envelope `lock` that
destroyed the SE key would make the same muscle-memory verb irreversible
without an offline artifact. Destruction got its own verb, its own typed
confirmation, and a proof obligation.

## 6. Write ordering (rekey / migrate) — no state may brick the vault

Ceremony proof first (interaction, no writes) → new `master.recovery` → vault
re-encrypt (atomic) → SE rewrap → registry. Every intermediate state opens
somehow: before the vault flips, the OLD SE key still opens the old vault;
after it flips, the NEW recovery blob opens the new one; a failed SE rewrap
is non-fatal and `secrets unlock` finishes the job. Creation is stricter —
any failure after `master.recovery` lands removes it (and the SE key), so a
retry finds no stale state.

## 7. Platforms

- **macOS** — primary; everything above.
- **Windows** — no SE: the VMK (as hex, UTF-8) goes through the existing DPAPI +
  Windows Hello keystore (`keychain_win.rs`, QSWK1 blob, unchanged format). The
  trust boundary remains the user account, per `WINDOWS.md`. ssh public-key
  logons still can't use DPAPI — leases or the recovery key there. The DPAPI
  entry is user-global, so test-mode flows never touch it.
- **Other unix** — no platform keystore: recovery key / env only, honest refusal.

## 8. Known gaps (deliberate, documented)

- `inbox merge` on an envelope vault is two prompts (keychain identity + SE
  unwrap); sharing one LAContext across a keychain item read and an SE key fetch
  is a follow-up.
- Old lease images carry KDF id `0x01` over a raw key (the pre-envelope writer
  hardcoded the byte). Readers treat the byte as advisory; the manifest MAC is
  the authority. Proven by a byte-for-byte reconstruction test.
- The displayed recovery key transits the terminal once, at enrollment; the
  ceremony says to clear scrollback. The paste-back is masked.
