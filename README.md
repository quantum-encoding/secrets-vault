# secrets-vault

[![Crates.io](https://img.shields.io/crates/v/secrets-vault.svg)](https://crates.io/crates/secrets-vault)
[![Docs.rs](https://docs.rs/secrets-vault/badge.svg)](https://docs.rs/secrets-vault)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

AES-256-GCM encrypted key-value vault for API keys and tokens, instead of plaintext
dotfiles. Ships a `secrets` CLI and an embeddable Rust library.

Since v2.5 there is **no master passphrase** (v2.5, `ENVELOPE_DESIGN.md`): the vault
master key is 32 random bytes, wrapped twice — by a Secure Enclave key that only a
Developer-ID-signed binary can use, and only after user presence (Touch ID, an
unlocked Apple Watch, or the device passcode; `--strict` narrows it to enrolled
biometry alone), plus a 256-bit recovery key shown once at enrollment and proven
typed-back before the vault is created. QVLT v2 encrypts **per entry**, so reading one secret decrypts exactly one
record — never the whole vault — and writes splice in without touching unrelated
ciphertext.

## Install

**On macOS, install the cask.** It is the Developer-ID-signed, notarized binary,
and on this tool the signature is not packaging polish — it is the credential the
vault authenticates:

```bash
brew install --cask quantum-encoding/tap/secrets   # Apple silicon
```

The Keychain item holding your master key is bound to that signature, and the
Secure Enclave key is reachable only by a binary carrying the
`keychain-access-groups` entitlement. **`cargo install secrets-vault` builds an
unsigned binary, which gets `-34018` on every Keychain call** — no Touch ID, no
Secure Enclave, no `unlock`. That is the toolchain working as intended, not a bug
to route around, and no flag turns it off.

An unsigned build is still useful for the library, the recovery-key path, and
every non-biometric surface. To get the biometric path from source you need your
own Developer ID Application certificate and `./sign.sh` — see
"Modifying this CLI" in the repository.

```bash
cargo install secrets-vault   # any platform; unsigned, so no biometric path
```

```toml
[dependencies]
secrets-vault = { version = "2", default-features = false }   # library only
```

## Quick start

```bash
secrets set STRIPE_SECRET_KEY        # TTY: masked prompt · piped: value read from stdin
secrets get STRIPE_SECRET_KEY        # to stdout — piped: exact bytes, TTY: + newline
secrets gen API_TOKEN                # random secret; the value is NEVER printed
secrets has API_TOKEN                # existence check — no unlock, no tap
```

Everyday commands:

```
set KEY [--stdin] [-p P] [--gsm|--remote|--inbox]
                                    Store a secret (value stays off argv: interactive
                                    masked prompt, or stdin when piped). A value passed
                                    as an argument is refused with exit 2 — it would
                                    land in shell history and in `ps`
gen KEY [--bytes N] [--force]       Generate + store randomly; never printed (default
                                    32 bytes → 64 hex chars)
get KEY [-p P]                      Retrieve — piped: exact bytes, no trailing
                                    newline; interactive TTY: one newline appended
                                    (display-only, keeps zsh's % off the value)
delete KEY                          Remove a secret
has KEY [-p P] [--scoped-only]      true/false; exit 0/1 — no unlock needed
list [--names-only] [--json]        Names only; --json emits `{"keys":[…]}` — values
                                    never appear. --names-only reads the plaintext
                                    index (no unlock); a bare `list` unlocks for
                                    MAC-verified names
env [--json]                        Emit all as `export KEY='…'` for eval
import / export                     KEY=VALUE lines in / out on stdin/stdout
migrate                             Run TWICE from v1: the first pass converts to QVLT
                                    v2 per-entry under the same pbkdf2 master (keeps a
                                    .v1.bak); the second converts that master to the
                                    envelope and retires the passphrase (enrollment
                                    ceremony, then the Keychain item is removed)
rekey                               Full re-encrypt under fresh keys: envelope vaults
                                    get a new master + NEW recovery key ceremony — run
                                    after revoking someone, then delete stale backups
```

```bash
echo -n "$VALUE" | secrets set KEY        # no prompt when stdin is a pipe
some-cmd | secrets import                 # KEY=VALUE lines, values never seen by you
```

> `eval $(secrets env)` puts the **entire** vault in the environment, where every child
> process inherits all of it — including `npm`/`pip` postinstall scripts and AI agents.
> On macOS, prefer the scoped commands below.

## The envelope master (no passphrase)

Enrollment runs a ceremony before the vault exists: a 256-bit recovery key
(Crockford base32 + check symbol) is shown **once** and must be typed back —
a typo refuses to create the vault. The master key is then wrapped twice:

1. by a per-vault **Secure Enclave** key in a team-prefixed access group — only the
   signed binary can use it, and only after user presence;
2. by the **recovery key** (AES-256-GCM) — the way back in after hardware changes,
   since SE keys don't survive them.

Three verbs control the tap path:

```bash
secrets unlock [--strict]   REPAIR / establish the tap path: from a recovery key
                            (new machine, changed fingerprint), or to re-enroll
                            after seal. Legacy (passphrase) vaults store their
                            passphrase behind Touch ID here — or run secrets migrate
secrets lock                End the broker and revoke every lease — safe, frequent,
                            reversible. On an envelope vault it removes no stored
                            unlock: the SE key and `master.se` are untouched and reads
                            still work behind a tap. A legacy vault also loses its
                            cached passphrase item
secrets seal                DESTROY the tap path outright: recovery key ONLY until
                            unlock re-enrolls. Refuses until the pasted recovery
                            key is proven to unwrap the master AND open the vault
```

`--strict` (macOS) makes the SE key biometry-only and self-invalidating on
enrollment change. That half is baked into the key at enrollment; the no-grace half
is not. Strictness is re-read per invocation from a plain marker file,
`$SECRETS_DIR/strict`, which any process running as you can delete — the SE key
stays biometry-only, but the reuse window comes back. That window is per
acquisition anyway: a non-strict tap covers a batch of reads inside one invocation
(one `LAContext`), never a later process, so a second `secrets get` taps again
either way.

## Scoped execution — the safe way to give a command secrets

Declare needs in `.secrets.toml` — **names only**, values stay in the vault
(see `.secrets.toml.example`):

```toml
[projects.myapp]
secrets = ["DATABASE_URL", "STRIPE_SECRET_KEY"]
```

```bash
secrets exec myapp -- cargo run
# one tap → decrypts ONLY those keys → injects them into the child's env

secrets session [MIN]       One tap starts a grant-checked, audited key broker:
                            `exec` runs tap-free for its lifetime (default 60m);
                            it answers one key at a time — the master key never
                            leaves the broker
secrets exec myapp --reason "deploy job" -- ./deploy.sh
secrets authorize claude myapp                       # grant agent → project
secrets authorize claude myapp --session-minutes 15  # …or timed
secrets revoke    claude myapp
secrets list-projects --json                         # projects + grant scopes
```

Nothing outside the declared list is ever decrypted. The values themselves live in
`Zeroizing` buffers on the vault side, but each one is copied into a plain `String`
on its way into the child's environment, and that copy is not zeroized — it survives
in the parent's memory until `exec` exits.

`exec` resolves the calling agent by walking the process ancestry and matching a
fixed list of nine known agent names (`claude`, `codex`, `cursor`, `gemini`, …)
against each ancestor's process name and executable path. A caller that **does**
resolve must hold a grant for the project, else `exec` fails closed. A caller that
resolves to nothing — running under `node` or `python`, a renamed binary, a plain
shell — is treated as a human at the keyboard: the grant check is skipped entirely
and the biometric tap alone runs the command. The session broker is stricter, and
denies a peer whose pid resolves to no agent. Agent identity is a **soft** layer
either way (spoofable by a same-user adversary); the hard boundary is the tap.

For a caller that resolves to an agent, the key list is bound a second time — to the
central `$SECRETS_DIR/projects.toml`. Any name the manifest asks for that the central
file does not declare for that project is refused before the vault opens, and a
project absent from that file cannot be `exec`'d by an agent at all. The repo-local
`.secrets.toml` remains the path for a human in their own checkout; it is not a
declaration an agent can lean on, because the process asking to read a key must not
choose which keys it may read. This bounds an agent that plays by the rules:
`projects.toml` is same-user writable, so it stops the agent that asks for too much,
not the one that rewrites the file first.

## Leases — one tap, bounded tap-free reads

```bash
secrets lease create myapp --ttl 2h   # ONE tap: declared keys → encrypted lease
secrets lease get myapp KEY           # no tap; also transparent via get -p / exec
secrets lease status [--json]         # live leases (purges expired); no tap
secrets lease revoke myapp            # destroy NOW — key crypto-erased; no tap
```

The lease key lives in a *non-biometric* Keychain item in the same entitlement-gated
access group — tap-free for this signed binary, unreachable for anything else — and
the authoritative expiry is enforced on every read. Tap-free means tap-free for any
same-user caller of the CLI: the lease narrows a compromise to one project's declared
keys, until expiry, one audited read at a time.

**Calendar windows:** a project may declare when its credentials make sense, and the
tap then authorizes the window — reads inside it are tap-free, reads outside it are
refused exactly as if no lease existed (no oracle):

```toml
[projects.trading]
secrets = ["BROKER_API_KEY", "BROKER_API_SECRET"]

[projects.trading.window]
hours = "09:30-16:00"
tz = "America/New_York"
days = "mon-fri"
grace_before = "30m"
grace_after = "30m"
until = "2026-09-04"
```

`window` sits beside `secrets` in the project's table, not inside it. `hours` and `tz`
are required; `days`, the graces (30m each way by default) and `until` are optional.

Evaluated in the named zone at read time (DST-correct, embedded tzdb). A 3am read of
market-hours credentials is a bug or an intruder — with a window, both fail by default.

## Agent inbox — a write-only drop box

Agents can generate and *seal* secrets with no tap at all (`set --inbox`, X25519/age
sealed to the owner's public key); the owner merges everything into the vault at the
prompt and never sees the values transit anywhere:

```bash
secrets set NEW_KEY --inbox   # agent side: seal, no Touch ID
secrets inbox list            # names + new/overwrite (no tap, no values)
secrets inbox merge           # open + merge + wipe; failures stay behind
secrets inbox drop NAME       # reject one without merging
secrets inbox init            # keypair (identity → Keychain, recipient → inbox.pub)
secrets inbox repair          # re-pin the recipient from the identity — ONE tap
```

The recipient is **pinned** in a no-ACL Keychain item that only a binary carrying this
code signature can write. `inbox.pub` is a readable mirror of it; sealing compares the
two and refuses on a disagreement rather than adopting the file, because the file is
the half a same-user process can rewrite and adopting it is how a redirected seal
succeeds. `secrets inbox repair` is the one command that re-pins, and it costs a tap
because it reads the identity to do so.

A vault whose identity predates the pin has nothing to compare against. Sealing still
works and warns; `inbox merge` and `inbox repair` pin it, because both already hold
the identity behind a tap. Pinning is never done on the sealing path — deriving the
recipient means reading the identity, and that would put a Touch ID prompt in front of
whichever headless agent happened to seal first.

An entry that will not open at merge was sealed to a different public key. The value
was delivered to whoever holds that key, so rotate it at the source; dropping the entry
tidies the inbox and undoes nothing.

On an envelope vault a merge is **two** prompts, not one: the inbox identity is a
Keychain read of its own and the master comes from the Secure Enclave path, and no
single auth context spans both. Only a legacy pbkdf2 vault merges under one tap,
where the identity and the master are two items read from the same context.

## Machine-readable output — and the one that is not safe

`--json` on `list`, `list-projects` and `lease status` emits **names, counts,
scopes and durations only** — no value ever appears in any of them.

That makes them safe to render, but only two are safe to call *unattended*:
`list --names-only --json` reads the plaintext name index and `lease status --json`
reads lease metadata — neither opens the vault. A bare `list --json` wants
MAC-verified names and `list-projects --json` wants the encrypted grant registry, so
both unlock: interactively that is a Touch ID prompt, and headless they fail closed.
Wire the first two into a GUI or dashboard; treat the other two as commands a human
is present for.

`secrets env --json` is the exception: it emits VALUES. It exists for `eval`-style
injection and must never be wired into anything that renders, logs, or caches output.

## Other backends

A project can pull from Google Secret Manager (`[gsm]`) or any secret manager with a
CLI via a generic `[backend]` block — reads return on stdout and writes are piped to
stdin, so values never land in `argv`. AWS Secrets Manager, HashiCorp Vault, Doppler
and 1Password recipes are in `.secrets.toml.example`.

## Windows

Supported target — see `WINDOWS.md`. The trust boundary is the user **account**, not
a code signature: the master key rests under DPAPI and every read prompts Windows
Hello. DPAPI is unavailable to ssh public-key logon sessions — use the recovery key
or a lease there. `unlock --no-presence` stores the key under DPAPI with *no* Hello
gate (any process running as you can open it); only for boxes with no Hello enrolled
where that trade is understood.

## Library

```rust,no_run
use secrets_vault::Vault;

let mut vault = Vault::new();
vault.set("API_KEY", "sk-secret-123");

let encrypted = vault.encrypt("passphrase")?;          // legacy passphrase format
let vault = Vault::decrypt(&encrypted, "passphrase")?;
assert_eq!(vault.get("API_KEY"), Some("sk-secret-123"));
```

The library is CLI-dep-free (`default-features = false`). `Vault` covers the whole-vault
passphrase API (`new` `from_map` `get` `set` `delete` `keys` `iter` `len` `is_empty`
`to_map` `encrypt` `decrypt` `to_shell_exports` `to_json`, plus `is_valid_key`,
`parse_env_lines`, `encrypt_blob`/`decrypt_blob`); the QVLT v2 per-entry API is
`MasterSecret` / `VaultReader` / `v2_create` / `v2_kdf` / `v2_salt` / `is_v2` /
`KDF_RAW` (`random_salt`, `random_bytes` alongside) — decrypt exactly one record,
splice writes without decrypting anything else.

## Cryptography

| Component | Algorithm |
|---|---|
| Entry encryption | AES-256-GCM (NIST SP 800-38D), per-entry key |
| Per-entry / manifest / registry keys | HKDF-SHA256 |
| Master key (envelope) | 32 random bytes, no KDF; wrapped by Secure Enclave P-256 ECIES + AES-256-GCM under the 256-bit recovery key |
| Master key (legacy/passphrase) | PBKDF2-HMAC-SHA256, 600k iterations (RFC 8018) |
| Manifest integrity | HMAC-SHA256, constant-time verify |
| Recovery key codec | Crockford Base32 + mod-37 check symbol |
| Length hiding | 32-byte size buckets |
| Salt / nonce | 128-bit / 96-bit, random, fresh per save |

Authenticated encryption — tampered data is rejected, not decrypted to garbage. Secret
values are zeroized on drop. A wrong passphrase fails GCM authentication immediately.

The file format is binary-compatible with the [Zig implementation](https://github.com/quantum-encoding/quantum-zig-forge).

## Environment

| Variable | Description |
|---|---|
| `SECRETS_MASTER_KEY` | 64-hex master key for THROWAWAY vaults (tests/CI): honoured only when `SECRETS_DIR` is also set, loudly ignored otherwise, malformed = hard error. It is a full-vault unlock sitting in ambient process state — the same hazard class as `SECRETS_PASSPHRASE`, renamed, not removed. Stripped from `exec` children. |
| `SECRETS_PASSPHRASE` | Legacy-format (v1 / pbkdf2 v2) vaults only, same `SECRETS_DIR` gate — kept as migration fuel; envelope vaults never consult it. Stripped from `exec` children. |
| `SECRETS_DIR` | Vault directory (default `~/.config/secrets`); a symlinked dir is refused |
| `SECRETS_NO_KEYCHAIN` | Bypass the platform keystore entirely (PTY test harnesses / recovery-only operation). Reads skip it; writes skip it too — `unlock` stores no key, enroll/`migrate` do no platform wrap, `seal` leaves the Windows DPAPI entry alone. It never widens access: the recovery key becomes the only way in |
| `SECRETS_LEASE_KEYSTORE=file` | Test/portability lease keystore (key beside the lease, `0600`) — never for real use |
| `SECRETS_GSM_ACCOUNT` | Override the active `gcloud` account for the GSM backend |
| `SECRETS_GSM_IMPERSONATE` | Service account to impersonate for GSM |
| `SECRETS_APPROVAL_DIR` | Approval handshake dir (default `~/.secrets/pending_approvals`) |
| `SECRETS_APPROVAL_TIMEOUT_SECS` | Approval wait before failing closed (default 30) |
| `SECRETS_DEBUG_BROKER` | Windows session broker: log client-side named-pipe diagnostics |

## Testing

`cargo test` runs the in-source unit suite and nothing else — `tests/` holds no
integration target, so a release gated on `cargo test` alone ships untested end to
end. The three suites below are shell scripts, run by hand against throwaway vaults
in a temp `SECRETS_DIR` — never the real one, never Touch ID:

```bash
cargo test                # unit suite
tests/v2_e2e.sh           # end-to-end: broker, leases, calendar windows, both migrations
tests/masked_set.sh       # PTY: masked prompt never echoes; backspace edits round-trip
tests/enroll_ceremony.sh  # PTY: recovery key shown once, wrong paste-back refused
```

The first two drive the vault with `SECRETS_MASTER_KEY`; the ceremony suite runs
under `SECRETS_NO_KEYCHAIN` with no env master, so the interactive enrollment path
actually executes and no Secure Enclave key is ever created.

`tests/fixtures/pbkdf2_vault/` is a committed passphrase-era vault for the
pbkdf2 → envelope migration e2e.

## Design docs

`ENVELOPE_DESIGN.md` (the only one that ships with the crate) covers the
passphrase-free master-key envelope. The rest live in the repository:

| | |
|---|---|
| `QVLT2_SPEC.md` | The vault format and its guarantees; the broker wire protocol and its enforcement order |
| `LEASE_DESIGN.md` | Project leases, and calendar windows (§9) |
| `AGENT_SECRET_LIFECYCLE.md` | The sealed inbox: why an agent can write to the vault without being able to read it |
| `APPROVAL_PROTOCOL.md` | The real-time grant-approval handshake, and the registry it writes |
| `BROKER_PROTOCOL.md` | What a desktop app implementing that handshake must do |
| `PHONE_2FA_PROTOCOL.md` | A phone-side second factor. Design only — none of it is built |
| `WINDOWS.md` | What the Windows port does, and the guarantees it does not carry |

## License

MIT