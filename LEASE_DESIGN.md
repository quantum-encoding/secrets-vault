# Project Lease — one tap, time-boxed tap-free reads

**Status: implemented.** Companion to [`QVLT2_SPEC.md`](./QVLT2_SPEC.md) (vault format
+ session broker) and [`APPROVAL_PROTOCOL.md`](./APPROVAL_PROTOCOL.md) (grant
handshake). This document specifies the **lease**: a project-scoped, TTL-bound,
encrypted copy of a project's declared secrets that ONE Touch ID approval creates,
that subsequent reads consume **without** further taps, that the reading agent can
never decrypt directly, and that destroys itself at expiry. A project may also
declare a **calendar window** beside its key names, in which case the tap
authorizes a schedule as well as a duration and reads outside the declared
hours are refused as if no lease existed (§9).

---

## 1. Why a lease when the session broker exists

The v2 session broker (`src/session.rs`) already gives "one tap → tap-free reads":
a daemon holds the master secret in memory and serves grant-checked values over a
socket. The lease complements it; it does not replace it.

| Property | Session broker | Lease |
|---|---|---|
| Survives reboot / daemon exit / crash | ✗ (in-memory) | ✅ (on-disk ciphertext + Keychain key) |
| Scope of what one tap exposes | every project the caller holds a grant for, live vault | **one project's declared keys, frozen at create time** |
| Freshness | live (re-reads the vault per request) | snapshot (values as of lease creation) |
| Needs a running process | ✅ | ✗ |
| Time-boxing | broker lifetime (global) | per-lease TTL, enforced on read |
| Value transport | socket | in-process (CLI opens the file itself) |

Use a broker for an attended multi-project work session; use a lease to hand an
agent exactly one project's credentials for a bounded window, robust to the broker
dying, the machine rebooting, or the work outliving a socket.

## 2. The key-placement question (answered honestly)

The whole design reduces to one question: **where does the lease decryption key
live so that reads need no tap, but the agent cannot decrypt the lease file
directly?** Options considered:

- **(a) Key file on disk next to the lease (0600).** Rejected: any same-uid
  process reads both files and decrypts offline, forever. The encryption would be
  decoration. (This exact layout ships **only** as an explicit, documented
  test-mode: `SECRETS_LEASE_KEYSTORE=file`, §8.)
- **(b) Key held by the session broker.** Rejected: dies with the daemon /
  reboot, which is precisely the gap the lease exists to fill.
- **(c) Key derived from machine identity (IOPlatformUUID etc.).** Rejected:
  those identifiers are readable by any local process — obscurity, not a boundary.
- **(d) Non-biometric data-protection Keychain item, gated by the
  `keychain-access-groups` entitlement.** **Chosen.** The item is written with
  `kSecUseDataProtectionKeychain` into the team-prefixed access group
  `VLK8CVU5H3.io.quantumencoding.secrets` — the same group the vault master
  already uses — but with **no `SecAccessControl`** (no `UserPresence`, no
  biometry). Data-protection keychain items are reachable **only** by binaries
  whose code signature carries that access-group entitlement (proven in this
  repo by elimination: without it, `SecItemAdd` → `-34018`). So:
  - Reads need **no tap** — there is no user-presence ACL on the item.
  - `security find-generic-password`, python `ctypes`, or any other same-uid
    tool the agent shells out to gets `errSecMissingEntitlement` — the only
    sanctioned path to the key is **through the signed `secrets` binary**, which
    enforces TTL, project scope, agent binding, and auditing before releasing a
    value. The binary is signed with the hardened runtime (`sign.sh`:
    `--options runtime`), so the classic bypass — attach a debugger / inject a
    dylib into the entitled process — is refused by the OS.

This is the strongest placement consistent with the existing model: the same
entitlement boundary that already protects the vault master, minus the
user-presence ACL — which is exactly the property being traded away, once,
knowingly, at lease creation, by the human's tap.

**What (d) does NOT claim** (residual risk, §7): any same-uid process can still
run `secrets lease get <project> <key>` itself. Tap-free means tap-free for
everyone with your uid. The lease's guarantee is *narrowing*, not exclusion: a
same-uid compromise during the window gets **that project's declared keys, until
expiry, one audited read at a time** — not the vault.

## 3. Trust anchor: the Keychain item carries the TTL, not the file

The lease Keychain item (service `io.quantumencoding.secrets`, account
`lease:<project>`) stores a small JSON document:

```jsonc
{
  "v": 1,
  "project": "myapp",
  "key": "<64 hex chars — the random 32-byte lease master key>",
  "created": 1754500000,          // unix seconds
  "expires": 1754503600,          // unix seconds — THE authoritative expiry
  "agent": "claude",              // or null — soft caller binding (§6)
  "window": {                     // absent unless the project declares one (§9)
    "hours": "09:30-16:00",
    "tz": "America/New_York",
    "days": "mon-fri",            // absent = every day
    "grace_before_secs": 1800,
    "grace_after_secs": 1800,
    "until": "2026-09-04"         // absent = no end date
  }
}
```

Putting `expires` **in the Keychain item** rather than in (or beside) the lease
file is deliberate: the agent has arbitrary read/write on `~/.config/secrets/`,
so any expiry stored in the filesystem could be forged or extended. The Keychain
item can only be written by the entitled binary, whose only item-writing code
path is `lease create` — which demands the vault master, i.e. a tap. **TTL
enforcement therefore rides the same boundary as the key itself.**

The calendar window (§9) rides it for the same reason: the schedule the human
approved is a field of this item, so nothing with the agent's filesystem access
can widen the hours it may read in.

## 4. The lease file: a QVLT v2 container under a raw key

`<secrets-dir>/leases/<project>.lease` (dir 0700, file 0600) is a **standard
QVLT v2 file** (`QVLT2_SPEC.md` §4) — same parser, same validation order, same
per-entry AES-256-GCM with AAD name binding, same 32-byte length bucketing, same
whole-file manifest MAC. No new crypto and no new format: the only novelty is
that the `MasterSecret` is constructed from the **random 32-byte lease key**
(`MasterSecret::from_raw_key`) instead of a PBKDF2 passphrase derivation — the
expensive KDF is pointless for a full-entropy random key, and every HKDF
derivation downstream (`qvlt2:entry:`, `qvlt2:manifest`) is unchanged.

Entries are stored under their **bare key names** (`DATABASE_URL`, not
`myapp/DATABASE_URL`) — the file itself is the project scope. Reads use
`VaultReader::decrypt_one`, so a lease read decrypts exactly one record.

Properties inherited for free:

- **Tamper detection**: any file edit fails the manifest MAC or a GCM tag.
- **Cross-project transplant**: copying `projA.lease` over `projB.lease` fails
  structurally — project B's lease key can't verify project A's MAC (fresh
  random key + fresh salt per lease).
- **Rollback across leases**: every `lease create` generates a fresh key, so a
  hoarded copy of an older lease file is dead ciphertext the moment the lease is
  recreated, revoked, or expired. Within a single lease's lifetime the file is
  written exactly once (create) — there is no older same-key sibling to roll
  back to.

## 5. Lifecycle

```
secrets lease create <project> [--ttl 90m] [--agent claude]     ← ONE Touch ID
secrets lease get    <project> <KEY>                            ← no tap (alias: read)
secrets lease status                                            ← no tap; purges expired
secrets lease revoke <project>                                  ← no tap (destroying access is free)
```

**Create** (the tap): load the project's declared names from `.secrets.toml` /
`projects.toml` (names only, same manifest `exec` uses; local-vault backend
only) → unlock the vault (the Touch ID sheet names the keys, project, TTL,
agent, and the calendar window when the project declares one (§9) — the human
sees exactly what they are approving) → decrypt exactly the
declared keys → write the lease file atomically (0600 temp, fsync, rename,
directory fsync) → store the Keychain item. If the resolved/explicit agent has
no current registry grant for the project, a `Session` grant expiring with the
lease is recorded — so the Touch-ID fallback path and `list-projects` stay
consistent with the lease window, and revocation semantics stay in one place.
An existing lease for the project is revoked (key destroyed) before the new one
is written. The default TTL is 60m; TTLs beyond 24h print a warning — **unless
the project declares a calendar window** (§9), which bounds the grant by
schedule rather than by a continuous span, so the uninterrupted 24h the warning
describes is not what the tap is approving. A windowed lease takes its expiry
from the window's `until` bound when it has one (§9.3).

**Read** (no tap), normative order — *expiry is enforced on read, not by a
cleanup timer*:

1. Load the Keychain item for `lease:<project>`. Missing → no lease (callers
   fall through to the broker/Touch-ID chain).
2. `now >= expires` → **EXPIRE**: delete the Keychain item FIRST (crypto-erase —
   the ciphertext is dead from this instant), then best-effort overwrite +
   unlink the lease file, audit, and report expired. A lease that outlives its
   TTL by a month of machine sleep still dies on its first touch.
3. Calendar window (§9): if the lease records one, evaluate it at `now` in its
   named zone. Closed — **or unevaluable** — returns **no lease**, the same
   verdict step 1 gives when there is nothing there at all, so a prober learns
   nothing about when the hours are. The audit keeps the truth for the owner:
   **DENY-WINDOW**, with the reason. Nothing is destroyed: unlike expiry, a
   closed window is a refusal the lease survives, and the next read inside the
   hours is served.
4. Agent binding (§6): if the lease records an agent, the caller's
   process-ancestry resolution must match, else **DENY** (audited).
5. Open the lease file under the lease key (full §4 validation incl. MAC),
   `decrypt_one` the requested key, audit **SERVE**, return the value. A key not
   in the lease is **NOT-IN-LEASE** (the lease's key list was human-approved;
   nothing outside it is served, ever). A keystore item whose lease file has
   vanished is an orphan: the key is destroyed here (**PURGE-ORPHAN**) and the
   read reports no lease.

**Status**: per lease — project, keys, expiry countdown, agent binding, and for
a windowed lease its schedule plus the next open or close rather than a
remaining duration (§9.3). The scan enumerates `leases/*.lease`, so what it can
see, it purges: expired leases, and lease files with no Keychain item (dead
ciphertext). The mirror-image orphan — a **Keychain item whose file is gone** —
is not reachable from a directory listing and is never visited by `status`; it
is purged by the first `read` of that project (step 5 above).

**Revoke**: Keychain item deleted first, then the file overwritten + unlinked.
No tap: destroying access must never be gated. Any time-boxed registry grant
recorded at create simply expires on its own schedule.

**Secure delete, stated honestly**: on APFS/SSDs, overwriting a file does not
reliably destroy the old extents (copy-on-write, wear-leveling). The overwrite
is best-effort hygiene; the **real** deletion is the Keychain key destruction —
AES-256-GCM ciphertext without its key is noise. This is the same crypto-erase
argument FileVault relies on.

## 6. Integration with the existing chains

- `secrets get KEY -p <project>`: broker → **lease** → Touch ID Keychain → TTY.
  The broker stays first: it serves live values and enforces grants server-side;
  the lease is the offline fallback. Every lease miss (absent, expired, denied,
  key not leased) falls through silently, exactly like a broker miss.
- `secrets exec <project> -- cmd`: broker fast path → **lease fast path** (all
  declared keys must be served from the lease, all-or-nothing, mirroring the
  broker batch) → Touch ID + registry/approval path. A lease-served exec prints
  how it was served and how long the lease has left.
- `secrets lock`: revokes **all** leases, in addition to removing the biometric
  master and ending the broker. `lock` means lockdown; a survivable tap-free
  path contradicting it would be a trap.
- `secrets rekey`: revokes all leases (loudly). Rekey's stated use is revoking a
  party who may hold old key material — a live lease **is** old key material
  with a sanctioned no-tap read path. A rekey that left leases alive would
  revoke nothing, same argument as the stale-backup warning (`QVLT2_SPEC.md`
  §5.1).
- Vault writes (`set`/`delete`/`import`) do **not** touch leases; a lease is a
  declared snapshot and may go stale (§7). Rotation flows that must cut off the
  old value immediately should `lease revoke` (free) or `rekey`.

Agent binding is the same **soft** layer the registry uses
(`registry::resolve_agent`, process ancestry): it prevents accidents, labels the
audit trail, and matches the broker's model — it is not a hard boundary, and the
design does not pretend otherwise (spec §3.1 language applies verbatim).

Every lease event is appended to `<secrets-dir>/lease.log` (0600):
`CREATE` / `SERVE` / `DENY` / `DENY-WINDOW` / `NOT-IN-LEASE` / `EXPIRE` /
`PURGE-ORPHAN` / `TAMPER` / `REVOKE` — timestamps, project, key **names**,
agent, verdicts. Never values. `CREATE` records the approved window alongside
the key names and the TTL; `DENY-WINDOW` is the only record that an
out-of-hours read happened, since the caller was told there was no lease.

## 7. Residual risk (read before relying on this)

1. **Same-uid readers during the window.** Any process running as you can invoke
   the sanctioned CLI path and receive the leased project's declared values until
   expiry (subject to soft agent binding). This is the explicit trade the
   human's tap approves. Blast radius: one project, declared keys only, TTL
   window, one audited line per read.
2. **Entitlement boundary = code-signature boundary.** The Keychain item is safe
   from unentitled readers only as long as macOS enforces code signing and the
   hardened runtime. An attacker with root, SIP disabled, or a stolen signing
   identity for this team is outside the model (as they are for the vault master
   item — this is not a new exposure).
3. **Ancestry spoofing.** The agent binding is bypassable by a same-uid process
   arranging its parentage (spec §3.1). Narrows accidents, not adversaries.
4. **Clock rollback.** `expires` is compared against the system clock; an admin
   rolling the clock back revives an expired-but-not-yet-purged lease. Identical
   exposure to registry `Session` grants today. (Purge-on-read means the window
   for this is only until the first post-expiry touch.)
5. **Staleness.** The lease is a snapshot; a `set`/`rekey` after creation does
   not update it. Consumers can be handed a superseded value until expiry.
6. **Plaintext in the reading process.** Served values exist in the CLI/child
   process memory during use, as with every read path in the tool. `Zeroizing`
   covers the vault side — the decrypted record inside this process. It does
   **not** follow the value into a child: `exec` converts each value to a plain
   `String` and hands it to the `Command` env map, and neither of those wipes
   itself. Once a value is in a child's environment it is beyond this tool's
   reach in any case; the honest claim is that the vault-side buffer is
   zeroized, not that a served secret is zeroized everywhere.
7. **Calendar windows have limits of their own** — unbounded grace fields, a
   one-day look-back, and an `until` bound that does not consult the weekday
   list. They are set out in §9.4 rather than repeated here.
8. **`SECRETS_LEASE_KEYSTORE=file`** stores the lease key in a 0600 file beside
   the lease — offline-decryptable by any same-uid reader. It exists so
   `cargo test` and the e2e suite can run unsigned and headless (the same reason
   `SECRETS_MASTER_KEY` exists), and for non-macOS builds where there is no
   Keychain. It is a test/portability mode, never a recommendation, and it can
   never weaken an *existing* Keychain-backed lease (the env var changes where
   new keys are stored and looked up, not what an existing item's ACL is).

## 8. Files & knobs

| Path | What |
|---|---|
| `<secrets-dir>/leases/<project>.lease` | QVLT v2 container, per-project, 0600 |
| Keychain `io.quantumencoding.secrets` / `lease:<project>` | lease key + TTL + binding + window (entitled binaries only, no tap) |
| `<secrets-dir>/lease.log` | append-only audit, 0600, names/verdicts only |
| `SECRETS_LEASE_KEYSTORE=file` | test/non-macOS keystore: `leases/<project>.key` (0600) instead of Keychain |
| `[projects.<name>].window` in `.secrets.toml` / `projects.toml` | calendar window declaration, beside that project's `secrets` list (§9) |

TTL grammar: `30s`, `90m`, `2h`, `1d`, or a bare number (minutes). Default `60m`;
`> 24h` warns — **except** when the project declares a window (§9), where the
grant is a schedule rather than a continuous span and the warning would describe
a trade the human is not making. Grace durations in a window use the same
grammar, plus `0` (a lease TTL of zero is rejected; zero grace is a legitimate
declaration).

## 9. Calendar windows — a schedule, not just a duration

A TTL bounds reads by **how long**; a window bounds them by **when**. One tap
then authorizes the *schedule*: reads inside the declared hours are tap-free,
and a read outside them is refused exactly as if no lease existed. Nothing
legitimately reads market-hours credentials at 3am, so a read that does is a bug
or an intruder — and with a window, both fail by default rather than succeeding
silently for the rest of the TTL.

Implementation: `src/window.rs` (declaration, parsing, evaluation),
`src/lease.rs` (metadata + the read-path gate), `src/main.rs`
(`parse_window`, expiry derivation, the sheet and `lease status`).

### 9.1 Declaration

A window is a sibling of `secrets` inside the project's table, in either
manifest the lease already reads (repo-local `.secrets.toml`, else
`projects.toml` in the secrets dir):

```toml
[projects.trading]
secrets = ["BROKER_KEY", "BROKER_SECRET"]

[projects.trading.window]
hours = "09:30-16:00"
tz = "America/New_York"
days = "mon-fri"
grace_before = "30m"
grace_after = "30m"
until = "2026-09-04"
```

| Field | Required | Meaning |
|---|---|---|
| `hours` | ✅ | `"HH:MM-HH:MM"` in `tz`'s civil time. Open must be strictly before close — **overnight windows are rejected**, not silently wrapped |
| `tz` | ✅ | IANA zone name (`America/New_York`). Not an offset, deliberately — see 9.2 |
| `days` | | `"mon-fri"`, `"mon,wed,fri"`, a single day. Ranges do not wrap (`fri-mon` is an error, not a weekend). Absent = every day |
| `grace_before` | | Duration before the open, so a job that fires *at* the open still reads. Defaults to `30m` |
| `grace_after` | | Duration after the close, for post-close reconcilers. Defaults to `30m` |
| `until` | | `"YYYY-MM-DD"` — the last civil date (inclusive, in `tz`) the window opens. The authorisation must not outlive its reason |

Only the `[projects.<name>]` form carries a window. The fall-through shapes
`load_manifest` accepts for the key list — `[backend].secrets`, `[gsm].secrets`,
a flat top-level `secrets` — resolve names for any project name and so have no
project to attach a schedule to; a `window` written beside them is not read.

Every field is parsed and validated **at the tap**, not at 09:00 the next
morning: a bad zone, a backwards day range, an overnight `hours`, or a
malformed `until` fails `lease create` outright. The window is then copied into
the keystore metadata (§3) — raw strings, exactly as declared, so the anchored
item stays human-auditable — and validated once more there.

### 9.2 Evaluation

`Window::state(now)` answers `Open { closes }` or `Closed { next_open }` for one
instant, and it is computed **in the named zone at read time**, never resolved
to UTC at create time. An `America/New_York` window crosses a DST transition
most quarters; a UTC snapshot taken in EST would read an hour wrong for half the
year. `jiff` carries an embedded tzdb, so an unattended box with no system zone
files still evaluates correctly, and its `compatible` disambiguation settles the
DST edges deterministically (a skipped local time lands after the gap, an
ambiguous one takes the earlier instant).

The scan walks civil dates from **yesterday** forward — a `grace_before` can
pull an interval back across midnight, so today alone is not enough — and the
first date that satisfies both `days` and `until` decides: if `now` precedes
that day's open-minus-grace, the window is closed and that instant is the next
opening; if `now` precedes its close-plus-grace, the window is open. The search
gives up after 400 days and reports "never opens again", which is also the
honest answer once `until` has passed.

On the read path (§5 step 3) the verdict collapses to one bit and errs one way:

- **Open** → carry on to the agent binding.
- **Closed** → `NoLease`, audited `DENY-WINDOW`. The caller gets the *same*
  outcome as a project with no lease at all, so the CLI is not an oracle for
  when the hours are. A distinct "outside the window" error would leak the
  schedule to exactly the caller the window exists to stop.
- **Unevaluable** (a window that fails to parse at read time) → also closed,
  also audited, with the parse error in the log. A window that cannot be
  evaluated **fails closed**; it never falls back to "no window declared".

A refusal is not a revocation. The lease, its key, and its file all survive an
out-of-hours read, and the tap path is untouched — an attended off-hours read
falls through the chain (§6) to Touch ID, where a human is present to judge it.

### 9.3 Interaction with TTL, expiry and status

- **`until` bounds the expiry.** `end_of_authorisation` — the `until` date's
  close plus `grace_after`, in the named zone — is the natural end of the
  grant. With no `--ttl`, that instant *is* the lease expiry. With one, the
  shorter of the two wins: an explicit TTL can only narrow the window's bound,
  never extend it. A window whose `until` has already passed refuses at create
  ("nothing left to lease") rather than minting a lease that can never serve.
- **No `until`** and no `--ttl` → the ordinary 60m default. The window
  restricts *when* those 60 minutes are readable; it does not lengthen them.
- **The 24h warning is suppressed** for any windowed lease (§5, §8). A windowed
  lease is not a continuous tap-free span, so the sentence the warning prints
  would describe a trade nobody is making. The schedule itself is what the
  human must judge, which is why it is on the sheet.
- **The Touch ID sheet names the window**, its graces and its `until`, *and*
  the outer TTL beside it (`describe()`: `mon-fri 09:30-16:00 America/New_York
  ±30m until 2026-09-04`). Both bounds apply, so the sheet states both.
- **`lease status`** reports a windowed lease as its schedule plus `OPEN, closes
  in …` / `closed, opens in …` / `closed, never opens again` — the next
  transition, not a remaining duration. "3h left" on a lease that is shut for
  two of those hours answers the wrong question; what a caller needs to know is
  whether the next scheduled run can read. `--json` mirrors this under
  `window` (`schedule`, `state`, `closes_in_secs` / `opens_in_secs`, or
  `unevaluable` with the error). Names and durations only — no values, as with
  every `--json` surface.

### 9.4 Limits worth knowing before relying on a window

1. **Nothing bounds the grace fields.** They accept the full TTL grammar and
   are checked for nothing but parsing. A `grace_before` larger than the closed
   gap between two openings makes consecutive intervals overlap, and the window
   is then **permanently open** — a `30m` → `30h` typo turns a daily window into
   a 24/7 one (on `mon-fri` hours it leaves only a Friday-evening sliver
   closed). Nothing rejects it; the sheet's `±30h` is the one place a human
   would notice, which is an argument for reading the sheet, not a control.
2. **The look-back is exactly one day.** A `grace_after` past 24h can push an
   interval's end more than a calendar day beyond the date it started on, and
   the scan will not reach back far enough to find it — the read is refused
   although the declared interval still covers it. Fails closed, but it is a
   refusal the declaration does not predict.
3. **`until` does not consult `days`.** `end_of_authorisation` adds grace to the
   `until` date's close without asking whether that date is a permitted weekday.
   Set `until` to a Saturday on a `mon-fri` window and the lease's expiry is
   Saturday's notional close, while the last instant it can actually serve was
   Friday's. The lease outlives its last real opening, alive and permanently
   shut.
4. **The read path evaluates; it does not re-validate.** `read` calls `state`,
   not `validate`, on the window it loads from the keystore. Every disagreement
   between the two lands on *closed*, and the item is writable only by
   `lease create` behind a tap, so this costs nothing today — but the read
   path's confidence in a well-formed window is inherited from create time
   rather than established at the point of use.
