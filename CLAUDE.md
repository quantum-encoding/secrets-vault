# CLAUDE.md — `secrets` vault CLI

Guidance for AI agents (Claude Code and others) both **using** `secrets` to handle
credentials and **modifying** this CLI. `secrets` is a Developer-ID-signed Rust CLI
that replaces plaintext `export KEY=…` dotfiles with an AES-256-GCM vault whose master
key is wrapped by a Secure Enclave key released on **user presence** — Touch ID, an
unlocked Apple Watch, or the device passcode; only `--strict` narrows that to enrolled
biometry — plus per-project **child-only** injection so a command sees only the keys it
declared.

Repo: `quantum-encoding/secrets-vault` · Binary installs to `~/.local/bin/secrets`.

---

## Non-negotiable rules when handling secrets

These are the whole point of the tool — an agent that breaks them defeats it:

1. **Never print a secret value** to stdout, logs, or scrollback. To confirm a read
   worked, measure bytes — `secrets get KEY | wc -c` — never echo the value.
2. **Values never go in argv** (they show up in `ps`). Pass secrets only via **stdin**,
   the child's **env** (`secrets exec`), or a backend reference. When a consumer needs a
   secret in an HTTP header, feed it through stdin, not `-H "Bearer $TOK"`:
   ```bash
   # curl reads the auth header from a stdin config — token never in argv:
   secrets get API_TOKEN \
     | sed 's/.*/header = "Authorization: Bearer &"/' \
     | curl -sS -K - "https://api.example.com/v1/whoami"
   ```
3. **You (the agent) cannot self-approve.** The unforgeable boundary is the human's
   Touch ID tap. The native prompt appears **on the user's screen** when you run a
   `secrets` command from a tool shell — tell them to watch for it; it won't appear to you.
4. **Generating > setting.** Prefer `secrets gen KEY` — the value is never printed, so
   it never enters your context. There is no argv path to fall back to: `set` refuses a
   positional value outright (exit 2), naming the masked prompt and stdin instead. To
   store a value produced by another command, pipe it in — see "Storing a value you must
   not see" below.

## Everyday operations

```bash
secrets set  KEY               # interactive TTY: masked prompt, shows • per char, never echoes
echo -n v | secrets set KEY    # non-TTY: value read from stdin automatically (not argv)
echo -n v | secrets set KEY --stdin  # explicit stdin read (errors if a positional value is also given)
secrets gen  KEY [--bytes 64]  # generate random secret; value NEVER printed
secrets get  KEY               # read to stdout — pipe to a consumer, don't echo
secrets has  KEY               # existence check, NO Touch ID (reads the plaintext name index)
secrets list --names-only      # names only, no unlock/tap
secrets list --json            # {"keys":[{"project":…,"name":…}]} — combines with --names-only
secrets list-projects --json   # projects + grant scopes, as {"projects":[…],"grants":[…]}
secrets lease status --json    # {"leases":[…]}, empty array when there are none
secrets delete KEY
secrets import                 # ingest `KEY=VALUE` lines from stdin (agent-friendly store)
secrets migrate                # ONE leg per run. On a v1 vault: v1 → v2 per-entry, master
                               # still PBKDF2. Run it AGAIN for pbkdf2 → envelope, which
                               # retires the passphrase and deletes its Keychain item
secrets rekey                  # full re-encrypt; envelope vault: fresh master + NEW recovery
                               # key (ceremony) + SE rewrap. Run after revoking someone, then
                               # delete the stale backups it names
secrets seal                   # destroy the Touch ID path — recovery key ONLY until `unlock`
                               # re-enrolls. Refuses until the pasted recovery key is PROVEN.
```

**Envelope master (v2.5, `ENVELOPE_DESIGN.md`):** new vaults have NO passphrase.
The master key is 32 random bytes, wrapped by a per-vault Secure Enclave key
(Touch ID at unwrap) and by a one-time-displayed 256-bit recovery key (Crockford
base32 + check symbol) that enrollment makes you type back before the vault is
created — SE keys don't survive hardware swaps, and strict-mode keys
self-invalidate when the fingerprint enrollment changes, so recovery is routine,
not exotic. `lock` = broker + leases only (safe, frequent); `seal` = destroy the
tap path (proof-gated). Legacy pbkdf2 vaults keep working with a migrate hint.
Test vaults: `SECRETS_DIR` + `SECRETS_MASTER_KEY=<64 hex>` (the throwaway-only
env unlock — same hazard class as the old `SECRETS_PASSPHRASE`, same gate, also
scrubbed from `exec` children; legacy-format vaults still honour
`SECRETS_PASSPHRASE` as migration fuel).

**QVLT v2 (this repo's format — see `QVLT2_SPEC.md`):** every entry is encrypted
under its own HKDF-derived key. `get`/`exec` decrypt EXACTLY the requested records;
`set`/`gen`/`delete`/`import` splice without decrypting anything else. The session
broker (`secrets session`) is a KEY SERVER: it answers `GET <project> <key>` with one
grant-checked, audited value (`$SECRETS_DIR/session.log`, i.e.
`~/.config/secrets/session.log` by default — `~/.secrets/` is the unrelated approval
handshake dir) and never releases the
passphrase — a bare `secrets get` during a session still needs its own tap, by design.

**Project lease (`LEASE_DESIGN.md`):** ONE Touch ID copies a project's declared
secrets into an encrypted per-project lease; reads during the TTL need no tap, the
lease key lives in a non-biometric Keychain item only this signed binary can reach,
and the lease destroys itself at expiry (enforced on read, not by a timer):

```bash
secrets lease create myapp --ttl 2h   # ONE tap: declared keys → encrypted lease
secrets lease get myapp KEY           # no tap; also transparent via get -p / exec
secrets lease status                  # live leases (purges expired ones); no tap
secrets lease revoke myapp            # destroy NOW (key crypto-erased); no tap
```

**Calendar windows (goal 32A45613):** a project may declare a schedule beside its
key names — `window = { hours = "09:30-16:00", tz = "America/New_York", days =
"mon-fri", grace_before = "30m", grace_after = "30m", until = "2026-09-04" }` —
and the tap then authorizes the WINDOW: reads inside it are tap-free, reads
outside it are refused **exactly as if no lease existed** (no oracle; the audit
log records DENY-WINDOW). Evaluated in the named zone at read time (DST-correct,
embedded tzdb). `until` bounds the lease expiry; `lease status` shows next
open/close, not a duration. A 3am read of market-hours credentials is a bug or
an intruder — with a window, both fail by default.

`get -p <project>` and `exec` try broker → lease → Touch ID. Audit trail:
`~/.config/secrets/lease.log` (or `$SECRETS_DIR/lease.log`). `lock` and `rekey`
revoke all leases. Tests use `SECRETS_LEASE_KEYSTORE=file` (key beside the lease,
0600) — test/portability mode only, never for real use.

`secrets set KEY` with no value: if stdin is a TTY it shows a **masked prompt** (bullets
indicate length as you type — Backspace erases one, Enter submits, Ctrl-C aborts). If
stdin is **not** a TTY (piped/redirected) it reads the value from stdin. Either way the
value never touches argv.

### Storing a value you must not see (agent relay pattern)

When you fetch a credential from an API and must land it in the vault without it ever
transiting your context, pipe the extractor straight into `secrets import`:

```bash
create_token_somehow \
  | python3 -c "import sys,json; sys.stdout.write('NEW_KEY='+json.load(sys.stdin)['value'])" \
  | secrets import
# value existed only inside the pipe and the encrypted vault — never argv, never printed
```

The other route is the sealed inbox — `secrets set KEY --inbox` seals to the vault's
public recipient with no tap and no master key, and the operator merges it later behind
one. You cannot read back what you deposit, by design (`AGENT_SECRET_LIFECYCLE.md`).

If a seal is **refused** because `inbox.pub` disagrees with the pinned recipient, do not
work around it and do not rewrite the file: something changed the recipient outside
`secrets`, and sealing anyway would hand the value to whoever changed it. Report it and
let the operator run `secrets inbox repair`. A warning that the recipient is *unpinned*
is different and harmless — it means the vault predates pinning, and sealing proceeds.

## Scoped execution — the safe way to give a command secrets

Declare needs in `.secrets.toml` (names only; see `.secrets.toml.example`) — and, for
anything an agent will run, in the central `projects.toml` described below — then:

```bash
secrets exec myapp -- cargo run   # one tap; injects ONLY those keys into cargo's env
```

`exec` resolves the calling agent by walking the process ancestry and matching each
ancestor's process name and executable path against a hard-coded list (`KNOWN_AGENTS`
in `registry.rs`: claude, grok, codex, cursor, aider, copilot, gemini, cody, continue).
**A caller that matches nothing resolves to `None`, and every check below is then
skipped** — under `node`, under `python`, a renamed binary or a plain shell, `exec`
runs on a Touch ID tap alone, on the reading that a human is driving. Ancestry is also
spoofable by any same-user process, so this is accident prevention, audit and an
informed prompt — never a boundary. The boundary is the human's tap. (The session
broker is the exception: it resolves the peer server-side from the socket's audit token
and denies an unresolved caller — `session.rs`.)

A caller that DOES resolve is bound twice:

1. **A grant for the project**, else it fails closed — or is earned live through
   approval in aiconductor, which writes the grant into the encrypted registry.
2. **Its key list**, against the set `secrets authorize` recorded in the encrypted
   registry for that project. A name outside it is refused, and editing
   `projects.toml` does not widen it — the snapshot was taken when a human approved
   the grant, and changing it needs the master key and a tap. Re-authorize to
   re-anchor from the current manifest; that is also how you narrow a grant.

   A project authorized before it had a central declaration has no anchor, and falls
   back to `$SECRETS_DIR/projects.toml` alone. That file is plain and same-user
   writable, so a fallback grant bounds an agent that plays by the rules rather than
   one that does not — `secrets list-projects` marks which grants are in which mode,
   and `exec` says so as it runs. Either way the repo-local `.secrets.toml` is never
   the bound for an agent: for a human it is a convenience, for an agent it would
   mean the process asking to read a key chooses which keys it may read.

   The session broker applies the same rule to every `GET`.

The **user** authorizes (Touch ID):

```bash
secrets authorize claude myapp                       # permanent
secrets authorize claude myapp --session-minutes 15  # timed
secrets revoke    claude myapp
```

Prefer `exec` over `eval $(secrets env)` (which dumps the whole vault into the shell).

### Machine-readable output — what is safe, what is tap-free, and the one that is neither

`--json` on `list`, `list-projects` and `lease status` emits **names, counts,
scopes and durations only** — no value appears in any of them. Only two of the four
invocations are also tap-free, which is the separate property an unattended caller
needs:

| Command | Unlocks the vault? |
|---|---|
| `secrets list --names-only --json` | no — reads the plaintext name index |
| `secrets lease status --json` | no — lease metadata only, and purges expired leases |
| `secrets list --json` | **yes** — authenticated listing (MAC-verified names) |
| `secrets list-projects --json` | **yes** — the grant registry is encrypted |

The bottom two raise a prompt on the user's screen and fail closed headless, so a
GUI, a dashboard or a cron job polls the top two. `baton-hud`'s Secrets panel is
built on this surface.

`secrets env --json` is the exception and is **not** in that set: it emits
VALUES. It exists for `eval`-style injection and must never be wired into
anything that renders, logs, or caches its output.

## First-run / troubleshooting

- New (envelope) vaults are born unlocked: creation runs the enrollment ceremony and the
  Secure Enclave path works immediately. `secrets unlock` is the REPAIR verb — it
  re-establishes the tap path from the recovery key (new machine, after `seal`, changed
  fingerprint enrollment) and is where `--strict` is set.
- "Can't read the vault" on a LEGACY (passphrase) vault → run `secrets unlock` once
  (stores the passphrase behind Touch ID) — or better, `secrets migrate`. Headless reads
  fail closed either way until then.
- `secrets unlock --strict` is two halves with different durability. On an envelope
  vault, enrollment bakes a biometry-only ACL into the Secure Enclave key: no watch or
  passcode fallback, and it self-invalidates when the fingerprint set changes. That half
  is in the key. The no-grace half is not — strictness is re-read per invocation from a
  plain marker file, `$SECRETS_DIR/strict`, which any process running as you can delete;
  the key stays biometry-only, but the reuse window returns. That window is per
  acquisition anyway (one `LAContext`, 15s): a non-strict tap covers a batch of reads
  inside one invocation, never a later process.
- While the marker is present, a read that cannot build an authentication context is
  **refused**, not served without one. Serving it would hand back the value under the
  system's reuse grace — the single thing strict mode is turned on to prevent — and do
  it silently, since the sheet that would have shown the operator what happened is
  exactly what went missing. The error names which half failed: a missing
  LocalAuthentication class is a machine where strict can never work, a null context is
  a runtime failure that may not recur.
- Backends: local vault (default), Google Secret Manager (`[gsm]` in `.secrets.toml`), or
  any CLI-driven manager (`[backend] kind = "command"`). See README §5b.

---

## Modifying this CLI — build → SIGN → install (do not skip signing)

The biometric Keychain master key is bound to the binary's **code signature**. Rebuilding
strips the signature, so after any source change you MUST re-sign and reinstall or the
freshly built binary gets `-34018` (missing entitlement) on Keychain access:

```bash
cargo build --release && ./sign.sh && cp target/release/secrets ~/.local/bin/secrets
```

`sign.sh` uses the stable **Developer ID Application** cert + `secrets.entitlements`
(the `keychain-access-groups` entitlement). The access group is stable across rebuilds,
so previously-stored items stay reachable — re-signing is safe and does not orphan the vault.
Verify no regression after installing with `secrets has SOME_KEY` (no tap) then
`secrets get SOME_KEY | wc -c` (Touch ID — proves the new signature can still reach the key).

### Testing the masked prompt

`tests/masked_set.sh` drives the interactive `set` prompt over a PTY (via `expect`)
against a **throwaway vault** (`SECRETS_DIR` + `SECRETS_MASTER_KEY`, no Touch ID). It
asserts (1) the plaintext value is never echoed and (2) a typed value with a mid-word
Backspace edit round-trips byte-for-byte. Run after touching `read_masked`:

```bash
cargo build --release && tests/masked_set.sh
```

Skips cleanly if `expect` isn't installed.

`tests/enroll_ceremony.sh` drives the ENVELOPE ENROLLMENT ceremony the same way
(PTY, throwaway vault, `SECRETS_NO_KEYCHAIN` so the real Keychain/SE are never
touched): recovery key shown once, wrong paste-back refused, recovery key opens
the vault, three typos fail closed. Run after touching the ceremony,
`envelope.rs`, or the acquisition order. `tests/fixtures/pbkdf2_vault/` is a
committed passphrase-era vault (passphrase `envelope-migration-fixture`) that
lets the e2e exercise pbkdf2→envelope migration without any legacy binary.

### Source map

| File | Responsibility |
|---|---|
| `src/lib.rs` | Vault crypto core (AES-256-GCM, PBKDF2, zeroize) — pure Rust, no CLI deps |
| `src/main.rs` | CLI: arg parsing, prompts (incl. masked `read_masked`), command dispatch |
| `src/keychain.rs` | macOS Touch ID Keychain read/write (legacy passphrase item, inbox identity, lease keys, the pinned inbox recipient); routes to the Windows arm below |
| `src/envelope.rs` | Envelope master (v2.5): recovery-key codec + blob, Secure Enclave wrap/unwrap, per-vault SE key tags (`ENVELOPE_DESIGN.md`) |
| `src/keychain_win.rs` | Windows master key: DPAPI at rest + Windows Hello presence gate (`WINDOWS.md`) |
| `src/winacl.rs` | Windows owner-only DACLs — the `0600`/`0700` replacement |
| `src/registry.rs` | Encrypted agent→project grant registry, and the key set each project is authorized for (metadata only, no values) |
| `src/lease.rs` | Project lease: TTL-bound tap-free reads, key in a non-biometric Keychain item (`LEASE_DESIGN.md`) |
| `src/session.rs` | Session broker (key server): the shared enforcement pipeline + the Unix (socket) transport |
| `src/session_win.rs` | Session broker's Windows transport: named pipe, owner-only DACL, kernel peer attestation |
| `src/backend.rs` | Generic external secret-manager backend (`[backend] kind="command"`) |
| `src/gsm.rs` | Google Secret Manager backend |
| `src/inbox.rs` | Write-only sealed inbox (age/X25519) — seal with no tap against a pinned recipient, merge behind one tap |

### Conventions

- **Never** widen a code path so a secret can reach argv, a log line, or an un-zeroized
  buffer. Wrap plaintext in `zeroize::Zeroizing` and pass by stdin/env only.
- macOS is the primary target (Touch ID). Gate `libc`/Keychain code behind
  `#[cfg(target_os = "macos")]` with a non-macOS fallback so the crate still builds elsewhere.
- **Windows is a supported target** — see `WINDOWS.md` before changing anything
  platform-gated. Three things that matter there: the trust boundary is the user
  account, not the code signature (so Hello prompts on every read); DPAPI fails
  for ssh public-key logons, so the master-key path serves the interactive user
  only; and the session broker refuses rather than imitating its Unix guarantees.
  A `cfg(not(unix))` arm must be an honest behaviour, not just something that
  compiles — a stub that returns `None`/`Ok` where the Unix arm enforces
  something is a silent grant, not a fallback.
- **Type-check the Windows arms from macOS** — no Windows machine required:

  ```bash
  cargo check --target x86_64-pc-windows-msvc --all-targets
  ```

  `check` does not link, so it needs only `rustup target add x86_64-pc-windows-msvc`.
  Run it after touching anything under `cfg(windows)`, and after any reformat: a `///`
  block that drifts off its item is a hard error the default host check never sees,
  because it never parses those files at all. It type-checks; it does not run the
  Windows tests or prove runtime behaviour, which still needs the real machine.
- Keep the library (`lib.rs`) CLI-dep-free; CLI-only crates live under the `cli` feature.
