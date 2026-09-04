# Agent Secrets — Approval Protocol

Authoritative spec for the real-time approval handshake between **`secrets`** (the
Rust CLI) and **`aiconductor`** (the SwiftUI desktop app). The CLI side is
implemented and adversarially tested; this document is the contract the
aiconductor side builds against.

---

## 1. The security model (read this first)

When an agent (Claude, Grok, …) runs `secrets exec <project> -- <cmd>` and is **not**
already authorized for `<project>`, the CLI requests real-time approval from the
human via aiconductor. The non-negotiable property:

> **An agent running as your user must not be able to approve itself.**

The naive design — the CLI polls for a `*_response.json` and trusts its contents —
is **broken**: a same-user agent can watch the directory and write its own
`{"decision":"always"}` before aiconductor does, bypassing the human entirely.
(Don't rely on filesystem perms or an App Group container to stop this — a
non-sandboxed `npm postinstall` writes user-owned paths directly.)

**Therefore the response file is an UNTRUSTED "re-check" signal.** The approval is
real **only if a grant now exists in the encrypted registry** (`registry.enc`,
AES-256-GCM). The CLI ignores the response file's contents and re-reads the
registry; no grant → **fail closed**.

```
agent forges {"decision":"always"}  →  CLI re-reads registry  →  no grant  →  DENIED
human taps approve in aiconductor    →  grant written to registry.enc  →  CLI sees it  →  ALLOWED
caller resolves to no known agent    →  no grant is consulted  →  the unlock alone runs it (§1.1)
```

The hard, unforgeable boundary is the **Secure-Enclave biometric tap** that writes
the grant. The popup is informed consent; the tap is the authorization.

Nothing but the `secrets` binary writes that registry — aiconductor shells out to it
(§4) rather than writing grants itself. Two commands write a grant, and both sit
behind the vault unlock:

| Command | Grant written |
|---|---|
| `secrets authorize <agent> <project> [--session-minutes N]` | `always`, or a session grant expiring in N minutes |
| `secrets lease create <project>`, when the lease is bound to an agent (explicit `--agent`, else the resolved caller; `--any-agent` opts out) | a session grant expiring with the lease — and **only** if that agent holds none already, so `list-projects` and the Touch-ID fallback path tell the same story as the lease |

Neither is an escalation: the tap that opens the vault covers both. But a reader who
believes `authorize` is the sole writer will not know why an agent they never
authorized appears in `list-projects`.

### 1.1 Who this protocol covers — and who walks past it

The `agent` in a grant comes from `registry::resolve_agent`, which walks the process
ancestry looking for one of **nine hard-coded names** — `claude`, `grok`, `codex`,
`cursor`, `aider`, `copilot`, `gemini`, `cody`, `continue` — in a process name or in
a component of that process's executable path. Anything else resolves to **`None`**:
an agent running under a generic host (`node`, `python`), an unlisted agent, a plain
shell.

`exec` reads `None` as "a human is driving this" (`if let Some(agent) = agent` in
`main.rs`), and that one condition gates **everything on this page**: the
central-manifest key check (§3), the grant check, the approval request, and therefore
the popup. An unresolved caller that satisfies the unlock runs the child immediately,
with the key list from the caller's own `.secrets.toml`. No request file is written,
so no host ever learns the call happened.

The human case is why it is built this way, and the tap still stands underneath —
nothing opens the vault without it. But it is the ceiling on this whole protocol:
**it authorizes the callers it can name**, and process names are same-user spoofable
in both directions. `registry.rs` documents the resolution as a soft signal —
accident prevention, audit and informed prompts, not a hard boundary — and
`WINDOWS.md` §4 records the same gap for Toolhelp's basename-only view of the
ancestry.

---

## 2. Filesystem layout

| Purpose | Path | Notes |
|---|---|---|
| Approval handshake dir | `~/.secrets/pending_approvals/` | Override: `$SECRETS_APPROVAL_DIR`. Plain same-user dir — **no App Group entitlement / provisioning profile.** The CLI creates the whole path in one call and chmods `0700` onto **this leaf only**; the parent `~/.secrets/` keeps the process umask. The leaf is what blocks another user listing pending requests, and it holds everything — nothing else lives in `~/.secrets/`. (Windows is the mirror image: `harden_secrets_dirs` puts an inheritable owner-only DACL on the *parent*.) |
| Encrypted registry | `<secrets-dir>/registry.enc` | `<secrets-dir>` = `$SECRETS_DIR` or `~/.config/secrets`. AES-256-GCM (QVLT). The source of truth for grants. |

Note the two dirs differ by default (`~/.secrets/` vs `~/.config/secrets/`). aiconductor
only needs the **handshake dir** unless it writes the registry natively (§5, not recommended).

---

## 3. The request file (CLI → aiconductor)

When approval is needed, the CLI writes `<id>.json` into the handshake dir, where
`<id>` is a 32-char hex (16 random bytes):

```json
{
  "id":      "9f3a…",                       // also the filename stem
  "agent":   "claude",                      // resolved calling agent
  "project": "metatron-cloud-prod-v1",      // target project
  "command": "cargo",                       // child command (argv[0])
  "keys":    ["DATABASE_URL", "API_KEY"],   // requested secret names
  "reason":  "deploy staging build"         // OPTIONAL — `secrets exec --reason`;
                                            // omitted from the wire when not given
}
```

`reason` is a human justification shown on the aiconductor consent slab (and folded
into the OS Touch ID sheet's reason line) so the approver sees *why*, not just a bare
biometric scan. It is display-only intent, never an authorization input — the grant
still comes only from the human's biometric via the encrypted registry. Absent ⇒ the
prompt still shows agent/project/command/keys.

### What `keys` bounds — and what it does not

`keys` is the batch the human is being asked about, and on the wire it is **display
and audit only**. A grant has no key dimension at all: it is an (agent, project) pair
with a scope — §5's JSON is the entire shape — so approving this request authorizes
that agent for *the project*. A later `exec` of the same project with a different key
list needs no new approval.

What does bound the key list is a **second check, before the vault opens**, applied
only when the caller resolved to an agent (§1.1): every requested name must appear in
that project's `secrets = [...]` array in the **central** manifest,
`<secrets-dir>/projects.toml`. A repo-local `.secrets.toml` is honoured for a human
running `exec` in their own checkout and refused as a declaration for an agent — the
process asking to read a key must not choose which keys it may read — and a project
the central file does not declare at all refuses the `exec` outright. The tap-free
broker and lease paths take the same names, so the same bound covers all three.

The honest limit: `projects.toml` is an ordinary file in the secrets dir, owned and
writable by the same user the agent runs as. It puts the declaration out of reach of
the caller's cwd, which is the escalation it exists to stop; it is not a barrier
against a same-user adversary who can already write your home directory.

The CLI then blocks, polling every **100 ms** for `<id>_response.json`, up to a
**30 s** timeout (override `$SECRETS_APPROVAL_TIMEOUT_SECS`). On timeout it deletes
its request and fails closed.

---

## 4. aiconductor responsibilities (the recommended path: shell out)

**Do not reimplement the QVLT/PBKDF2/AES-GCM crypto in Swift.** Byte-matching the
registry format across two languages is where subtle, dangerous bugs live. Instead,
delegate the grant write to the `secrets` binary, which is the single source of
truth.

1. **Watch** `~/.secrets/pending_approvals/` (FSEvents / `DispatchSource`) for new
   `*.json` files that are **not** `*_response.json`.
2. **Parse** the request (`id`, `agent`, `project`, `command`, `keys`).
3. **Present** the themed glass-slab dialog, e.g.
   `🔐  {agent} wants {keys} from {project} → {command}`
   with four buttons, **labeled with their real security cost**:
   - `Allow once` — Touch ID each time; most secure
   - `Allow this session` — 15 min; callers resolving to this same agent id reuse it
   - `Always allow` — permanent; un-gated until revoked
   - `Deny` — fail closed
4. **On click**, run the installed `secrets` binary (its own biometric prompt fires
   here — that is the unforgeable tap), then write the signal file:

   | Button | Command to run |
   |---|---|
   | Allow once | `secrets authorize <agent> <project> --session-minutes 2` |
   | Allow this session | `secrets authorize <agent> <project> --session-minutes 15` |
   | Always allow | `secrets authorize <agent> <project>` |
   | Deny | *(run nothing — write no grant)* |

   Then **always** write `<id>_response.json` (any content — it's just the "re-check"
   beep) and dismiss the dialog.

   > **"Allow once"** maps to a short (2-min) session grant because the CLI verifies
   > via *a grant in the registry* — so "once" still needs one. Two minutes is
   > practically single-build; exactly-once consume-and-delete is a later refinement.

   > **What a session grant does and does not buy.** It is keyed by agent id, so
   > reuse is bounded to callers whose ancestry resolves to that id — not to "any
   > local process". Nor is it tap-free: on the ordinary `exec` path the unlock comes
   > *first* and the grant is then checked with the key material that unlock produced,
   > so every reuse inside the window still costs the human a tap. It is tap-free only
   > while a session broker or a project lease is serving the batch — those paths skip
   > the unlock, and they re-enforce the same grant themselves (`LEASE_DESIGN.md`,
   > `QVLT2_SPEC.md` §6.2).

5. **Locate the binary** — aiconductor needs the absolute `secrets` path
   (e.g. `~/.local/bin/secrets` or `/usr/local/bin/secrets`). This is the one
   coordination detail to pin per install.

### Sequence

```
CLI: write <id>.json ───────────────────────────────► aiconductor: FSEvent
CLI: poll for <id>_response.json                       aiconductor: show dialog
                                                       human: click "Allow this session"
                                                       aiconductor: run `secrets authorize … --session-minutes 15`
                                                       secrets: Touch ID → write grant → registry.enc
                                                       aiconductor: write <id>_response.json
CLI: response seen → re-read registry.enc → grant ✓ → inject + spawn child
CLI: delete <id>.json and <id>_response.json
```

---

## 5. Alternative: native registry write (NOT recommended)

If aiconductor must write the grant itself (no shell-out), it needs:
- The shared keychain entitlement `keychain-access-groups = VLK8CVU5H3.io.quantumencoding.secrets`
  to read the master passphrase (item: service `io.quantumencoding.secrets`,
  account `vault-master`, `UserPresence` ACL) via `LAContext`.
- A **byte-exact** reimplementation of the registry container. This section
  described the v1 shape (`"QVLT"` + `0x01`, PBKDF2, empty AAD) long after
  registry v2 replaced it, so an implementation written from it produced a
  container the CLI could not read — and the failure surfaces as "registry
  decrypt" on a grant that looked like it was written correctly. The current
  format is:
  - **`QRG2` layout:** `"QRG2"` (4 bytes) + 12-byte nonce + 16-byte GCM tag +
    ciphertext. No salt in the container — see the key below.
  - **Key** = `HKDF-SHA256(ikm = master_secret, salt = vault_salt,
    info = "qvlt2:registry")` → 32 bytes. It is DERIVED FROM THE VAULT MASTER,
    not from the passphrase directly, and the salt comes from the vault header
    rather than the registry file.
  - **AES-256-GCM with AAD = `"qvlt2:registry"`** — not empty. A container
    encrypted with empty AAD authenticates as corrupt, which is the symptom to
    expect if this is missed.
  - Plaintext = the registry JSON below.
- Registry JSON shape:
  ```json
  { "projects": { "<project>": { "gcp_project": "", "keys": ["<NAME>", …] } },
    "grants": { "<agent>": { "<project>": { "scope": "always" } } } }
  // session scope: { "scope": { "session": { "expires": <unix_secs> } } }
  ```
  `projects[<name>].keys` is the key set that project is authorized for, and it is
  load-bearing: `exec` and the broker both enforce against it in preference to
  `projects.toml`. **Round-trip it.** A writer that decrypts this document, keeps only
  `grants` and re-encrypts silently unanchors every project, dropping each one back to
  being bounded by a file any same-uid process can rewrite — with nothing failing and
  nothing logged. It is another reason to prefer the shell-out in §4, which cannot make
  this mistake.

This is strictly more work and more risk than §4. Prefer the shell-out.

---

## 6. Edge cases / guarantees

- **Forged response** (agent writes `<id>_response.json`, no grant) → CLI re-reads
  registry → no grant → **fail closed**. ✅ (tested)
- **aiconductor not running** → 30 s timeout → fail closed, with a hint to
  `secrets authorize <agent> <project>` out-of-band. ✅ (tested)
- **Deny** → aiconductor writes no grant, only the signal → CLI sees no grant →
  fail closed. ✅
- **Pre-authorized agent** (existing valid grant) → CLI proceeds **without** any
  request/popup, and **without** aiconductor running. The handshake is only for
  *new* authorizations.
- **Unresolved caller** (`node`, `python`, a plain shell — anything outside the nine
  names in §1.1) → **no grant check, no request, no popup**. The unlock alone runs the
  child, with the key list from the caller's own `.secrets.toml`. The tap is not
  bypassed and the human case is exactly what this is for, but it is the edge the
  claim "an agent needs a grant" rests on. ⚠️ (by design — §1.1)
- **Phase 2 / iOS**: the phone can't share this local dir. aiconductor (Mac) is the
  hub; it forwards the same request over the ztransfer relay to the phone / Cosmic
  Duck for out-of-band-on-a-separate-device approval. Same protocol, second transport.

---

## 7. CLI commands aiconductor invokes

```
secrets authorize <agent> <project>                       # permanent grant (Touch ID)
secrets authorize <agent> <project> --session-minutes <N>  # timed grant (Touch ID)
secrets revoke    <agent> <project>                       # remove a grant (Touch ID)
secrets list-projects                                     # inspect grants (Touch ID)
```

All are biometric-gated; the first three write the encrypted registry and
`list-projects` reads it. aiconductor never needs to touch the registry file directly
when using these.

---

## 8. Network-connection approvals (GuardianShield interactive firewall)

The **same** request/response handshake + glass-slab consent UI (SecretsApprovalKit)
is reused by GuardianShield's Network Extension to turn silent blocking into a
human-in-the-loop firewall. The request carries a `type` discriminator; absent ⇒
`secrets` (so §3 stays valid). Network requests set `"type": "network_connection"`.

### Why a different directory

The NE (`NEFilterDataProvider`) is **strictly sandboxed** — it cannot write
`~/.secrets/`. It writes into the shared **App Group container**:

```
~/Library/Group Containers/group.io.quantumencoding.workspace/pending_approvals/
```

Both GuardianShield (writer) and the approver app (reader) hold that App-Group
entitlement, so the dir is reachable by both. The approver's `SecretsApprovalCenter`
must watch this dir **in addition to** `~/.secrets/` (point it via the same
`$SECRETS_APPROVAL_DIR` mechanism, or watch both).

### Request file — `<id>.json` (NE → app)

```jsonc
{
  "id":          "<uuid>",            // also the filename stem; keys the paused flow
  "type":        "network_connection",
  "agent":       "Brave Browser",     // resolved process name
  "destination": "youtube.com",       // target host (or IP if no DNS name)
  "port":        443
}
```

### Response file — `<id>_response.json` (app → NE)

Unlike the secrets beep (whose content is ignored — the registry is the truth),
this content **IS authoritative**: there's no registry behind a firewall verdict, so
the NE resumes the paused flow from it.

```jsonc
{ "id": "<uuid>", "decision": "allow_once" }   // | "allow_always" | "deny"
```

- `allow_once` → `resumeFlow(flow, with: .allow())` for this flow only.
- `allow_always` → `.allow()` **and** add `destination` to the NE's dynamic allowlist
  (so subsequent flows to that host bypass the prompt entirely).
- `deny` → `resumeFlow(flow, with: .drop())`.

### NE-side contract (the non-obvious bits)

- **Defer, don't drop:** `handleNewFlow` returns `NEFilterNewFlowVerdict.pause()` and
  stores the `NEFilterFlow` keyed by `id`. Resume **on the same serial queue** as
  `handleNewFlow` to avoid the "Ignoring resume command for flow … which does not
  exist" race.
- **UDP is on a clock:** a paused **UDP** flow (QUIC / HTTP-3 = UDP 443) is
  **auto-dropped by the system after 10 s**. So the prompt timeout must be < 10 s and
  default to `deny` (fail-closed) on expiry.
- **Cache hard:** only the *first* flow to a new `(process, host)` pauses; decisions
  cache so a single web page's dozens of hosts don't each prompt.
- **Backstop:** if the approver app isn't running (no response), the NE must fail to a
  safe default after timeout and a drop-rate **circuit breaker** must auto-revert to
  audit — never black-hole connectivity (the "left it in enforce and nuked the
  internet" failure mode).
- **Trust boundary:** the response lives in the App-Group container (not the
  world-writable `~/.secrets/`), but it is still a *same-user* channel — acceptable for
  a firewall (Little Snitch trusts the GUI choice too) given the fail-closed default.
