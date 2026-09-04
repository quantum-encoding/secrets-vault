# Agent Secret Lifecycle — write-only inbox + batch merge

How an AI coding agent can **generate, use, durably save, and later rotate** secrets
without (a) stopping to ask you mid-run, (b) leaving plaintext in `/tmp` that gets
wiped, or (c) being able to read or silently overwrite your existing credentials.

Companion to `APPROVAL_PROTOCOL.md` (using existing secrets) — this covers the other
half: **creating** them.

---

## 1. The problem

An agent provisions a Cloudflare/AWS token mid-deploy, sets it in the environment,
then the run ends and the value is gone (left in `/tmp`, wiped). Two failures:

- **Security:** the secret sat in plaintext on disk, readable by any later process.
- **Epistemic loss:** the value is gone — you can't repeat the deploy or know what
  you had, forcing manual cloud-console rotation.

Writing it into the vault the normal way needs the AES-256-GCM **master key** →
a Touch ID prompt → interrupts the headless agent. We want **zero-interruption
writes** while keeping reads/overwrites strictly gated.

---

## 2. The write-only inbox (asymmetric, so writes need no tap)

A dedicated **age X25519 keypair** (RFC 9821 / `age` crate — vetted, pure-Rust; do
**not** hand-roll sealing):

| Key | Where | Who can use it |
|---|---|---|
| **recipient** (public, `age1…`) | pinned in a no-ACL Keychain item (`inbox-pub`), mirrored to `<secrets-dir>/inbox.pub` (0644) | anyone may read it to **seal**; only a binary with this code signature can change what is sealed to, and a file that disagrees with the pin refuses (see below) |
| **identity** (secret, `AGE-SECRET-KEY-…`) | **biometric Keychain** (UserPresence ACL, same item family as the vault master) | on macOS: only this signed binary, only after **Touch ID**. On Windows, weaker — see below |

The asymmetry is the point, and it is precise: an agent **seals** a new value with
the public recipient (no tap, no master key) and **cannot open anything already
sealed** — opening needs the identity, which needs a tap. For entries that are in the
inbox, it is a **one-way drop box**.

**Where new seals go is pinned.** The authoritative recipient is a no-ACL Keychain
item (`inbox-pub`) in the entitled access group — readable without a tap, writable
only by a binary carrying this code signature. `inbox.pub` is a mirror of it for
anything that wants to read the key off disk. `ensure_recipient` compares the two and
**refuses to seal on a disagreement**, naming `secrets inbox repair`; it never re-pins
on its own, because silently adopting the file is exactly how a redirected seal would
succeed. So the one-way property now covers both halves: an agent cannot open what is
in the inbox, and cannot choose where the next seal goes either.

`secrets inbox repair` is the only re-pin. It reads the identity — one tap — derives
the recipient from it and rewrites both the item and the file, so the answer never
comes from the file under suspicion.

> **Residual — a vault older than the pin.** Deriving a recipient means reading the
> identity, which trips its presence ACL. Doing that on the sealing path would raise a
> Touch ID prompt in front of whichever headless agent sealed first, destroying the
> zero-interruption property this feature exists for. So an identity that predates the
> pin is left alone there: sealing behaves as it always did and prints a warning, and
> the pin is recorded by `inbox merge` or `inbox repair`, both of which already hold
> the identity behind a tap. A vault that only ever seals and never merges therefore
> stays unpinned — no worse than before, and it says so on every seal.

> **An entry that will not open is evidence, not litter.** It was sealed to a
> different public key, so the value reached whoever holds that key. Rotate it at the
> source; `inbox drop` clears the entry afterwards and undoes nothing.

> **Windows.** There is no Keychain there: `store_inbox_identity` writes the identity
> as a DPAPI user-scope blob in the keyring dir, flagged presence-gated, and `secrets`
> raises a Windows Hello prompt before releasing it (`keychain_win.rs`). That prompt is
> enforced by *this binary*, not by the OS's hold on the key — DPAPI user scope has no
> code-signature binding, so any process in the same logon session can call
> `CryptUnprotectData` on the file and read the identity with no prompt at all. Same
> limit `WINDOWS.md` records for the master key: on Windows the trust boundary is the
> user account, not the signature. Read the identity row as "only this user" there.

> The Mac sealing keypair `PHONE_2FA_PROTOCOL.md` §5 needs for receiving sealed
> replies can reuse this identity rather than minting a second one. The keypair here
> exists (§7); the phone leg that would consume it does not (`PHONE_2FA_PROTOCOL.md`
> §12 — all ⛔), and its envelope is HPKE rather than age armor, so what carries over
> is the key and its Keychain home, not the format.

### Inbox entry (`<secrets-dir>/inbox.enc`, 0600, JSON-lines)

```jsonc
{ "name": "CLOUDFLARE_TOKEN", "sealed": "<age-armored ciphertext of the value>", "issued": 1750000000 }
```

**Name is plaintext, value is sealed.** Names aren't secret (the manifest lists
them); the value is write-only. So `inbox list` can show *what's pending* with no
tap, while values stay opaque until merge. New-vs-overwrite is **not** stored here —
it's computed at merge against the real vault (the agent can't know it while locked).

---

## 3. Commands

| Command | Touch ID? | Effect |
|---|---|---|
| `secrets inbox init` | no | generate the keypair; identity → Keychain, recipient → `inbox.pub` (idempotent; lazy-runs on first `--inbox` write) |
| `printf %s "$V" \| secrets set KEY --inbox` | **no** | seal the stdin value to `inbox.pub`, append entry. Zero interruption. A value in argv is refused (exit 2) — it would land in shell history and in `ps` |
| `secrets gen KEY --inbox` | **no** | generate random → seal → append (value never printed) |
| `secrets inbox list` | no | show pending **names** + count (values stay sealed) |
| `secrets inbox merge` | **one tap** | open the identity, decrypt every entry it can, merge them **all** into `vault.qvlt`, refresh the name index, then report the batch (new/⚠overwrite) and rewrite `inbox.enc` with only the entries that failed to open. Reporting is after the write — reject beforehand with `drop` (§4) |
| `secrets has KEY` / `secrets list --names-only` | no | **BUILT** — existence/name check from the plaintext index, no unlock |

---

## 4. The merge tap *is* the batch approval

Gemini's "write-only inbox" and the batch-group-approval decision are the **same
Touch ID tap** seen from two ends. One merge resolves the whole pending set:

```
$ secrets inbox list                 # no tap — this is the review step
3 pending (review, then `secrets inbox merge`):
  • CLOUDFLARE_TOKEN   (new)
  • DB_PASSWORD        (new)
  • STRIPE_KEY    ⚠ OVERWRITE                     ← would stomp a known-good value

$ secrets inbox drop STRIPE_KEY      # no tap — this is the only rejection
$ secrets inbox merge                # one tap — takes everything still pending
Merged 2 new + 0 overwrite into the vault:
  + CLOUDFLARE_TOKEN (new)
  + DB_PASSWORD (new)
```

- **new** keys merge freely.
- **⚠ overwrite** (name already in the vault) is classified at merge against the
  just-unlocked vault and **reported** — but reported *after* the write. `merge` opens
  every entry it can, pushes new and overwrite into one `view.write`, then prints the
  summary. There is **no per-entry selection and no rejection at the gate**: no
  `[ Merge selected ]`, no `[ Cancel ]`, nothing that stops an overwrite once the tap
  has happened.
- **Rejection therefore happens before the tap**, with `inbox drop <name>` — and
  `inbox list`, also tap-free, is what shows you the pending names and their
  new/⚠overwrite tagging while you can still act on them. Review with `list`, drop what
  you don't want, then merge.
- So the tap authorizes the **whole** pending batch, which is what makes §4's title
  literally true. "Biometric to overwrite, not to enter a new one" holds in the sense
  that an overwrite cannot land without a tap; it does not yet mean you can approve the
  new keys and refuse the overwrite in one gesture. A per-entry gate is a worthwhile
  refinement and is **not built** — §7 records the shipped behaviour.

---

## 5. One refinement on Gemini's design — no read-back

Gemini proposed `exec` "dynamically reads the un-merged inbox value for that
execution only." **Drop it.** It punches a hole in the write-only property (the
writing agent could pull freshly-sealed secrets back out before review), and it's
unnecessary: the agent already holds the value it just generated (it set it in
Cloudflare from its own in-memory copy). The inbox exists purely for **durable
safekeeping + future rotation**, never for read-back. Strict one-way drop:

- **Write (new):** no biometric → sealed into inbox. ✅
- **Overwrite/rotate:** allowed *into* the inbox; flagged ⚠ — but *reported* at merge,
  not gated there. Reject with `inbox drop` before the tap (§4). ✅
- **Read:** unchanged — lease/grant (local Touch ID or phone 2FA). ✅
- **Read-back of a seal already in the inbox:** **not possible on macOS** — the
  identity is in the biometric Keychain, bound to this binary's code signature. On
  Windows, bounded by the user account instead (§2). ✅
- **Redirecting where *future* seals go:** **possible today** — `inbox.pub` is
  unauthenticated (§2). ⚠️ open gap.

A compromised agent can write, and can neither read back what is already sealed nor
self-approve a vault read. What it *can* do is make itself the recipient of whatever
is sealed next. That is the one hole in the write-only story, and it is open.

---

## 6. Rotation (the payoff)

```
agent: request new credential from the cloud provider (Cloudflare API)
agent: printf %s "$NEW" | secrets set CLOUDFLARE_TOKEN --inbox   # sealed, no tap
agent: test the new credential from its in-memory copy
…you, later: secrets inbox list  → ⚠ OVERWRITE CLOUDFLARE_TOKEN   # review, no tap
…you, later: secrets inbox merge → one tap → merged + reported
```

You never look up the old value, never lose the new one, and the overwrite cannot land
without your tap — exactly the safe, scriptable rotation loop. Review is the `list`
step: `merge` reports the overwrite, it does not stop for it (§4).

---

## 7. Build status

- ✅ **`secrets has` / `secrets list --names-only`** — plaintext name index
  (`<secrets-dir>/index.json`, refreshed on every save; names only, never values),
  no unlock.
- ✅ **`age` keypair + Keychain identity** — `age` 0.11 (X25519, `armor` only, no
  default features). Recipient → `inbox.pub` (0644); identity → biometric Keychain
  (`inbox-identity`, UserPresence). Same sealing primitive PHONE_2FA §5 reuses.
- ✅ **`set/gen --inbox`** — seal to `inbox.pub` (no tap, no master), append to
  `inbox.enc` (0600, JSON-lines). Rejects `--gsm`/`--remote` (local-vault only).
- ✅ **`inbox init|list|merge|drop`** — init (tap-free keypair, lazy on first write);
  list (names + new/⚠overwrite from the index, no tap); merge (one tap via a shared
  `read_accounts` auth context → opens identity + master together, classifies
  new-vs-overwrite against the unlocked vault, merges, refreshes the index, keeps
  failed entries); drop (reject one, no tap).
- ✅ **Verified:** seal/open round-trip + write-only property (a different identity
  cannot open) — `cargo test inbox`; `list`/`drop` + new/overwrite tagging end-to-end.

**On-device step still to confirm with a physical tap:** `inbox init` / `set --inbox`
store the identity via `SecItemAdd` (needs the signed binary + keychain entitlement,
same as `unlock`), and `inbox merge` reads identity + master under one shared
`LAContext` (one tap in normal mode; strict mode demands a fresh tap per item by
design). Build + `./sign.sh` + install, then verify the single-tap merge on-device.
